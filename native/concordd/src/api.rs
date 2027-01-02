//! The panel API (GET/POST /cgi-bin/api?a=...), answered natively. Same contract as the shell CGI
//! of r8-fix29 (native/concordd/tests/api.rs holds its recorded answers): token / Host / Origin checks, status
//! codes, JSON shapes and messages. Reads are done here without starting any process; changes
//! that start / stop / apply run `concordd service ...` as a child process, under the state lock;
//! module updates are update.rs, the kite-cn refresh kitecn.rs.
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::http::{percent_decode, Request, Response};
use crate::settings::{ini_set, Def, Ini};
use crate::util::{
    cat, current_id, digits, json_str, kv_get, mtime, nonempty, read_text, redact, run_service, tail_lines, token,
    valid_id, Limit, Out, Paths, STATE_LOCK,
};

type R = Result<Response, Response>;

/// How long a wrong token's 401 is held back (http.rs answer_held)
const WRONG_TOKEN_DELAY: Duration = Duration::from_secs(1);

fn out(status: &'static str, ctype: &str, body: Vec<u8>) -> Response {
    let mut r = Response::new(status, ctype, body);
    r.headers.push(("Cache-Control", "no-store".into()));
    r.headers.push(("X-Content-Type-Options", "nosniff".into()));
    r
}
fn json(status: &'static str, body: String) -> Response {
    out(status, "application/json; charset=utf-8", body.into_bytes())
}
fn text(body: String) -> Response {
    out("200 OK", "text/plain; charset=utf-8", body.into_bytes())
}
fn ok(extra: &str) -> Response {
    json("200 OK", if extra.is_empty() { "{\"ok\":true}".into() } else { format!("{{\"ok\":true,{extra}}}") })
}
fn fail(msg: &str, status: &'static str) -> Response {
    json(status, format!("{{\"ok\":false,\"error\":{}}}", json_str(msg)))
}
/// an error with the underlying reason (script stderr, curl's message, the exit code) as `detail`;
/// the panel shows both
fn fail_d(msg: &str, detail: &str, status: &'static str) -> Response {
    if detail.trim().is_empty() || detail.trim() == msg {
        return fail(msg, status);
    }
    json(status, format!("{{\"ok\":false,\"error\":{},\"detail\":{}}}", json_str(msg), json_str(detail.trim())))
}
/// the last `n` non-empty lines of a script's stderr (then stdout), redacted, on one line, and its
/// exit code: why a script failed when it printed no "ERROR ..." line of its own
fn why(o: &Out, tok: &str, n: usize) -> String {
    let pick = |t: &str| -> String {
        let r = redact(t, tok);
        let v: Vec<&str> = r.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        v[v.len().saturating_sub(n)..].join(" | ")
    };
    let mut w = pick(&o.stderr);
    if w.is_empty() {
        w = pick(&o.stdout);
    }
    if o.code != 0 {
        w = if w.is_empty() { format!("退出码 {}", o.code) } else { format!("{w}（退出码 {}）", o.code) };
    }
    if w.is_empty() {
        "脚本没有任何输出".into()
    } else {
        w
    }
}
fn bad(msg: &str) -> Response {
    fail(msg, "400 Bad Request")
}
/// a script that ran into its time limit (killed with its process group, the lock is released
/// when the handler returns): 504 with what it was doing
fn timeout(what: &str, l: Limit) -> Response {
    json(
        "504 Gateway Timeout",
        format!(
            "{{\"ok\":false,\"error\":{},\"detail\":{},\"timeout\":{}}}",
            json_str(&format!("{what}超时（{} 秒），已终止", l.secs())),
            json_str(&format!("脚本 {} 秒内没有结束，已连同它启动的进程一起终止（service.log 有记录）", l.secs())),
            l.secs()
        ),
    )
}
/// Err(504) when the script timed out
fn in_time(o: Out, what: &str, l: Limit) -> Result<Out, Response> {
    if o.timed_out {
        Err(timeout(what, l))
    } else {
        Ok(o)
    }
}

/// Value of query parameter `k` (first match), url-decoded.
fn qs(q: &str, k: &str) -> String {
    for kv in q.split('&') {
        if let Some(v) = kv.strip_prefix(k).and_then(|r| r.strip_prefix('=')) {
            return if v.contains(['%', '+']) { percent_decode(v) } else { v.to_string() };
        }
    }
    String::new()
}

struct Ctx<'a> {
    p: &'a Paths,
    req: &'a Request,
    ini: Ini,
    tok: String,
    id: String,
}

impl Ctx<'_> {
    fn q(&self, k: &str) -> String {
        qs(&self.req.query, k)
    }
    fn post_only(&self) -> Result<(), Response> {
        if self.req.method == "POST" {
            Ok(())
        } else {
            Err(fail("use POST", "405 Method Not Allowed"))
        }
    }
    fn need_id(&self) -> Result<(), Response> {
        if self.id.is_empty() {
            Err(bad("id?"))
        } else {
            Ok(())
        }
    }
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.req.body).into_owned()
    }
    fn first_line_body(&self) -> Vec<u8> {
        let b = self.body_text();
        let l = b.split('\n').next().unwrap_or("").replace('\r', "");
        if l.is_empty() && b.is_empty() {
            Vec::new()
        } else {
            format!("{l}\n").into_bytes()
        }
    }
    fn running(&self) -> bool {
        crate::util::core_alive(self.p).is_some()
    }
    /// `profile::run` ARGS (in-process; the caller holds the state lock); its error (last 3
    /// lines, redacted) as a 400 answer
    fn profiles(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String, Response> {
        match crate::profile::run(self.p, args, stdin.unwrap_or(b"")) {
            Ok(d) => Ok(self.profile_done(d)),
            Err(e) => Err(self.profile_err(&e)),
        }
    }
    /// what a profile command printed (its warning logged), without the trailing newlines
    fn profile_done(&self, d: crate::profile::Done) -> String {
        if !d.warn.is_empty() {
            crate::util::log(self.p, "profile", &redact(&d.warn, &self.tok));
        }
        let mut s = String::from_utf8_lossy(&d.out).into_owned();
        while s.ends_with('\n') {
            s.pop();
        }
        s
    }
    /// a profile command's error (last 3 lines, redacted) as a 400 answer
    fn profile_err(&self, e: &str) -> Response {
        let e = redact(e, &self.tok);
        let e = tail_lines(&e, 3);
        let m: String = e.split('\n').map(|l| format!("{l} ")).collect();
        bad(&m)
    }
    /// service apply -> "apply":{"state":..,"message":..}
    fn apply_json(&self) -> String {
        self.apply_run().json()
    }
    /// `service apply` and how far it got (N-3: run/apply.phase, service.rs APPLY_PHASE_FILE)
    fn apply_run(&self) -> Applied {
        self.apply_run_in(Limit::Apply)
    }
    /// [`Self::apply_run`] under `limit` (R1-3: the re-apply of a recovery runs in Limit::Recover;
    /// the script reads its own deadline, util::DEADLINE_ENV, and does not begin a restart it cannot
    /// finish in it)
    fn apply_run_in(&self, limit: Limit) -> Applied {
        let pf = self.p.run.join(crate::service::APPLY_PHASE_FILE);
        let _ = fs::remove_file(&pf);
        let o = run_service(self.p, &["apply"], true, limit);
        let phase = cat(&pf).trim().to_string();
        let last = if o.timed_out {
            format!("ERROR 生成并应用配置超时（{} 秒），已终止", limit.secs())
        } else {
            let l = tail_lines(o.stdout.trim_end(), 1);
            if l.trim().is_empty() {
                // no "STATE message" line at all: the script died early, say why
                format!("ERROR 生成并应用配置失败：{}", why(&o, &self.tok, 3))
            } else {
                l
            }
        };
        let (st, m) = match last.split_once(' ') {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None => (last.clone(), String::new()),
        };
        crate::updater::wake();
        Applied { state: st, message: m, timed_out: o.timed_out, phase }
    }
}

/// What `service apply` answered (the `apply` object of an answer) and, for N-3, whether it ran
/// out of time and how far it got
struct Applied {
    state: String,
    message: String,
    timed_out: bool,
    phase: String,
}

impl Applied {
    fn json(&self) -> String {
        format!("\"apply\":{{\"state\":{},\"message\":{}}}", json_str(&self.state), json_str(&self.message))
    }
    /// BUG-1: OK (hot reload taken) or SAVED (core not running, used at the next start) left the
    /// new settings in force; REJECTED / ERROR / anything else did not (NetProxy
    /// host/config.go:325-326: any apply error rolls the transaction back)
    fn kept(&self) -> bool {
        matches!(self.state.as_str(), "OK" | "SAVED")
    }
}

/// N-2 / N-3: how the running core is brought back after an apply that did not keep the new
/// settings (settings.ini / options are put back first)
#[derive(Clone, Copy, Debug, PartialEq)]
enum RuntimeFix {
    /// the core was not touched (refused, put back with its listeners running, generation failed)
    /// or was not running before
    Unchanged,
    /// it ran before and is stopped now (stopped after a failed put-back, a restart that failed or
    /// was cut off): started again on the restored settings
    Start,
    /// it runs but on what is not the old profile, or nobody knows (put-back not taken, restarted,
    /// or the apply ran out of time after its PUT): the restored settings applied again
    Reapply,
    /// fix14 #5: the PUT went unanswered and the apply had no time left to restart the core
    /// (phase unknown): the files only, the answer says the core's state is unknown. No second
    /// full apply under the state lock (NetProxy config_transaction.go:341-351: when the runtime
    /// cannot be recovered safely the disk is restored, runtime recovery is not attempted and
    /// the result is reported as partial)
    Unknown,
    /// R1 (r12): the core had to be killed during the apply (phase cleanup_failed: SIGKILL after
    /// the stop timeout): the files only, nothing is started or re-applied, the answer says the
    /// runtime recovery is paused until the device reboots (NetProxy config_transaction.go:341-349
    /// rollbackConfigApply with ErrForcedTermination)
    Forced,
}

/// N-2 / N-3: None when the new settings stay (the apply kept them, or ran out of time after the
/// core had taken them: phase committed / saved, read instead of guessing from the timeout);
/// otherwise what the running core needs. NetProxy config_transaction.go:361-400
/// restoreConfigApply: the runtime is restored only when the transaction affected it and it was
/// running before (journal.WasRunning), after the files.
fn runtime_fix(kept: bool, timed_out: bool, phase: &str, was_running: bool, running_now: bool) -> Option<RuntimeFix> {
    if kept || (timed_out && matches!(phase, "committed" | "saved")) {
        return None;
    }
    // R1 (r12): a killed core is never started again by the recovery, whatever else holds
    if phase == "cleanup_failed" {
        return Some(RuntimeFix::Forced);
    }
    Some(if !was_running {
        RuntimeFix::Unchanged
    } else if !running_now {
        RuntimeFix::Start
    } else if phase == "unknown" {
        RuntimeFix::Unknown
    } else if matches!(phase, "reload" | "affected") {
        RuntimeFix::Reapply
    } else {
        RuntimeFix::Unchanged
    })
}

/// N-4: a file's content before a write; None only when it does not exist. Any other read error
/// is an error, and the write does not happen (NetProxy createConfigSnapshot,
/// config_transaction.go:169-176: only os.IsNotExist is "no file", every other error stops the
/// transaction before anything is written)
fn snapshot(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The apply transaction of a=settings and a=options (BUG-1, N-2..N-5, API-5): the files a write
/// changes, as they were before it, and whether the core ran. NetProxy
/// host/config_transaction.go:84-150 beginConfigApply (snapshots + journal.WasRunning) →
/// :337-400 rollbackConfigApply / restoreConfigApply (the disk first, then the runtime, each
/// failure reported as its own: 磁盘恢复失败 / 旧 runtime 恢复失败).
struct Txn {
    snaps: Vec<(std::path::PathBuf, Option<Vec<u8>>)>,
    /// r13 #1: whole profile directories (a profile's files are flat: meta, url, config.yaml ...):
    /// each regular file as it was, or None for a directory the transaction creates (removed
    /// again on the way back)
    dirs: Vec<(PathBuf, Option<DirSnap>)>,
    was_running: bool,
}

/// the regular files directly in a directory, by name, with their content
type DirSnap = Vec<(std::ffi::OsString, Vec<u8>)>;

/// r13 #1: a profile directory before a profile_update / profile_delete / profile_add changes it
/// (N-4: an error other than NotFound stops the transaction before anything is written, NetProxy
/// config_transaction.go:169-176). None when it does not exist.
fn snapshot_dir(d: &Path) -> std::io::Result<Option<DirSnap>> {
    let rd = match fs::read_dir(d) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut v = Vec::new();
    for e in rd {
        let e = e?;
        if e.file_type()?.is_file() {
            v.push((e.file_name(), fs::read(e.path())?));
        }
    }
    v.sort();
    Ok(Some(v))
}

/// r13 #1: a directory back to its snapshot: emptied of what the transaction added and its files
/// written back (0600 in a 0700 directory, as the profile store keeps them); removed when it did
/// not exist
fn restore_dir(d: &Path, before: Option<&DirSnap>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match fs::remove_dir_all(d) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let Some(files) = before else { return Ok(()) };
    fs::create_dir_all(d)?;
    fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    for (n, b) in files {
        crate::util::write_atomic(&d.join(n), b, 0o600)?;
    }
    Ok(())
}

/// How an apply that did not keep the new settings was undone
struct Undo {
    message: String,
    /// unchanged | restored | failed | unknown
    runtime: &'static str,
    runtime_error: String,
}

impl Undo {
    fn json(&self) -> String {
        let mut j = format!("\"restored\":true,\"runtime\":{}", json_str(self.runtime));
        if !self.runtime_error.is_empty() {
            j.push_str(&format!(",\"runtime_error\":{}", json_str(&self.runtime_error)));
        }
        j
    }
}

impl Txn {
    fn begin(c: &Ctx, files: &[&Path]) -> Result<Txn, Response> {
        Txn::of(files, c.running())
            .map_err(|(n, e)| fail(&format!("无法读取当前的 {n}（{e}），本次修改未应用"), "500 Internal Server Error"))
    }

    /// the snapshots of `files` (N-4: a read error other than NotFound is the file's name and
    /// the error, nothing is written then)
    fn of(files: &[&Path], was_running: bool) -> Result<Txn, (String, std::io::Error)> {
        let mut snaps = Vec::new();
        for f in files {
            match snapshot(f) {
                Ok(b) => snaps.push((f.to_path_buf(), b)),
                Err(e) => return Err((file_name(f), e)),
            }
        }
        Ok(Txn { snaps, dirs: Vec::new(), was_running })
    }

    /// r13 #1: directory `d` joins the transaction as it is now (a 500 when it cannot be read,
    /// nothing is written then)
    fn dir(mut self, d: &Path) -> Result<Txn, Response> {
        let s = snapshot_dir(d).map_err(|e| {
            fail(&format!("无法读取当前的 {}（{e}），本次修改未应用", file_name(d)), "500 Internal Server Error")
        })?;
        self.dirs.push((d.to_path_buf(), s));
        Ok(self)
    }

    /// r13 #1: directory `d` was created by the transaction (profile_add): removed on the way back
    fn created(&mut self, d: &Path) {
        self.dirs.push((d.to_path_buf(), None));
    }

    /// fix14-2 #2 / #6: a write inside the transaction failed (the first of several files, or a
    /// key half way through a settings write): every file goes back to its snapshot and the answer
    /// is a 500 that says whether they did (`restored`). Nothing is applied. NetProxy host/config.go
    /// :280-282 (the rename of the candidate fails → rollbackConfigApply) and :170-182 (a candidate
    /// write error is the answer, never ignored)
    fn write_failed(&self, what: &str, e: &dyn std::fmt::Display) -> Response {
        let (restored, back) = match self.restore_disk() {
            Ok(()) => (true, "，已恢复原设置（本次修改未保存）".to_string()),
            Err(re) => (false, format!("，且恢复原设置失败：{re}")),
        };
        json(
            "500 Internal Server Error",
            format!(
                "{{\"ok\":false,\"error\":{},\"detail\":{},\"restored\":{restored}}}",
                json_str(&format!("写入 {what} 失败{back}")),
                json_str(&e.to_string())
            ),
        )
    }

    /// every file back to its snapshot; the failures, joined
    fn restore_disk(&self) -> Result<(), String> {
        let errs: Vec<String> = self
            .dirs
            .iter()
            .filter_map(|(d, b)| restore_dir(d, b.as_ref()).err().map(|e| format!("{}：{e}", file_name(d))))
            .chain(
                self.snaps
                    .iter()
                    .filter_map(|(p, b)| restore_file(p, b.as_deref()).err().map(|e| format!("{}：{e}", file_name(p)))),
            )
            .collect();
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("；"))
        }
    }

    /// After the apply: Ok(None) when the new settings stay (a timed-out apply that had finished
    /// is turned into its real answer); Ok(Some(undo)) when the files were put back (and the
    /// runtime as [`runtime_fix`] says); Err(500) when the files could not be put back (the
    /// runtime is then left alone: starting it would use the settings that failed).
    fn finish(&self, c: &Ctx, a: &mut Applied) -> Result<Option<Undo>, Response> {
        let Some(fix) = runtime_fix(a.kept(), a.timed_out, &a.phase, self.was_running, c.running()) else {
            if a.timed_out {
                // N-3: the script was cut off after the core had taken the profile
                let saved = a.phase == "saved";
                a.state = if saved { "SAVED" } else { "OK" }.into();
                a.message = format!(
                    "{}（应答超时，但超时前已完成）",
                    if saved { "核心未运行，启动时生效" } else { "已热重载" }
                );
            }
            return Ok(None);
        };
        let cause = if a.timed_out { "应用超时" } else { "应用失败" };
        if let Err(e) = self.restore_disk() {
            crate::util::log(c.p, "concordd", &format!("apply failed and the files were not put back: {e}"));
            return Err(fail(
                &format!("{cause}，且磁盘恢复失败：{e}（核心运行未恢复：设置文件不是原来的）"),
                "500 Internal Server Error",
            ));
        }
        let base = format!("{cause}，已恢复原设置（本次修改未保存）");
        let rt = match fix {
            RuntimeFix::Unchanged => {
                return Ok(Some(Undo { message: base, runtime: "unchanged", runtime_error: String::new() }))
            }
            RuntimeFix::Unknown => {
                crate::util::log(c.p, "concordd", "apply failed, files put back, core state unknown (not re-applied)");
                return Ok(Some(unknown_undo(&base)));
            }
            RuntimeFix::Forced => {
                crate::util::log(c.p, "concordd", "apply failed, files put back, core was killed: not started again");
                return Ok(Some(forced_undo(&base)));
            }
            RuntimeFix::Start => {
                // R1-3 (r12): the start has the recovery's budget (NetProxy
                // config_transaction.go:339); cut off, it is reported and not tried again
                let o = run_service(c.p, &["start"], true, Limit::Recover);
                if o.timed_out {
                    Err(recover_timeout("启动"))
                } else if o.code != 0 {
                    let e = cat(&c.p.run.join("last_error")).trim().to_string();
                    if start_recovery_forced(o.code, &e) {
                        // M1 (r12 §271): the recovery start failed and had to kill the core:
                        // marked as a forced kill in a transaction, so the next start in this
                        // boot is refused (NetProxy config_transaction.go:390-394)
                        crate::util::mark_cleanup_failed(c.p);
                        crate::util::log(
                            c.p,
                            "concordd",
                            "recovery start had to kill the core: not started again until the device reboots",
                        );
                        Err(crate::supervisor::CLEANUP_PAUSED.to_string())
                    } else {
                        Err(if e.is_empty() { why(&o, &c.tok, 2) } else { redact(&e, &c.tok) })
                    }
                } else {
                    Ok(())
                }
            }
            RuntimeFix::Reapply => {
                let r = c.apply_run_in(Limit::Recover);
                if r.kept() && !r.timed_out {
                    Ok(())
                } else if r.phase == "cleanup_failed" {
                    // R1 (r12): the re-apply had to kill the core: it stays down
                    Err(crate::supervisor::CLEANUP_PAUSED.to_string())
                } else if r.timed_out {
                    Err(recover_timeout("重新应用原设置"))
                } else {
                    Err(format!("{} {}", r.state, r.message).trim().to_string())
                }
            }
        };
        crate::util::log(c.p, "concordd", &format!("apply failed, files put back, runtime ({fix:?}): {rt:?}"));
        Ok(Some(match rt {
            Ok(()) => Undo {
                message: format!("{base}；已按原设置恢复核心运行"),
                runtime: "restored",
                runtime_error: String::new(),
            },
            Err(e) => Undo {
                message: format!("{base}；但核心运行恢复失败：{e}，请重启核心"),
                runtime: "failed",
                runtime_error: e,
            },
        }))
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// the answer of an apply inside a transaction: the apply alone when it kept the change, else
/// what was undone (message, restored, runtime) and the apply
fn undo_extra(undo: Option<Undo>, a: &Applied) -> String {
    match undo {
        Some(u) => format!("\"message\":{},{},{}", json_str(&u.message), u.json(), a.json()),
        None => a.json(),
    }
}

/// fix14 #5: the answer of an apply whose PUT went unanswered with no time left to restart: the
/// files are back, the running core was left alone and its state is not known
fn unknown_undo(base: &str) -> Undo {
    let e = "核心控制器无应答，未重新应用原设置，核心当前状态未知".to_string();
    Undo { message: format!("{base}；{e}，请检查或重启核心"), runtime: "unknown", runtime_error: e }
}

/// A2 (r12): an a=options switch (IPV6 / SNIFFER / SUB_DNS): absent, 0 or 1, nothing else
fn options_bool(v: &str) -> bool {
    matches!(v, "" | "0" | "1")
}

/// R1-3 (r12): a runtime recovery step cut off at [`Limit::Recover`]: said with its limit, and that
/// nothing starts the core after it (the script and what it started were killed)
fn recover_timeout(what: &str) -> String {
    format!("{what}超时（{} 秒），已终止，未再次启动核心", Limit::Recover.secs())
}

/// M1 (r12 §271): the API's recovery `service start` (RuntimeFix::Start) failed and its
/// clean-up had to kill the core (service.rs start: start_core failed, stop_core forced, last_error
/// the forced-kill text). NetProxy config_transaction.go:390-394: restoreRuntime returning
/// ErrForcedTermination marks the transaction cleanup_failed. Only this recovery path marks: a
/// plain `service start` whose clean-up kills the core does not (NetProxy lifecycle.go:604-616
/// failServiceStart terminates it without markCleanupFailed)
fn start_recovery_forced(code: i32, last_error: &str) -> bool {
    code != 0 && crate::supervisor::is_forced(last_error)
}

/// R1 (r12): the answer of an apply whose core had to be killed: the files are back, the core is
/// not started again (runtime "failed", the reason in runtime_error); NetProxy
/// config_transaction.go:341-349 (config.unsafe_recovery)
fn forced_undo(base: &str) -> Undo {
    let e = crate::supervisor::CLEANUP_PAUSED.to_string();
    Undo { message: format!("{base}；{e}"), runtime: "failed", runtime_error: e }
}

/// how long a request waits for the state lock before answering 409 (every holder now has a
/// time limit, so a short wait is enough and the panel learns at once that something else runs)
const LOCK_WAIT: Duration = Duration::from_secs(20);

macro_rules! lock {
    ($c:expr) => {
        match STATE_LOCK.take($c.p, LOCK_WAIT) {
            Some(g) => g,
            None => return Err(fail("正在执行其他操作，请稍后再试", "409 Conflict")),
        }
    };
}

pub fn handle(p: &Paths, req: &Request) -> Response {
    if req.path != "/cgi-bin/api" {
        if let Some(r) = static_gate(req) {
            return r;
        }
        return crate::http::static_file(p, &req.path);
    }
    match api(p, req) {
        Ok(r) | Err(r) => r,
    }
}

/// The access checks of /cgi-bin/api (Host, Origin, X-Token) and its methods, on the headers
/// alone: http.rs runs this before it reads or allocates any body byte (API-1: a 16 MiB
/// Content-Length from any local app used to be allocated before the token was looked at).
/// NetProxy checks Host / Origin / the secret in ServeHTTP before a handler reads the body
/// (httpapi/server.go:321, request.go:21-40). Some(answer) when the request is refused.
pub fn gate(p: &Paths, req: &Request) -> Option<Response> {
    if req.path != "/cgi-bin/api" {
        return static_gate(req);
    }
    let ini = Ini::load(&p.dir.join("settings.ini"));
    access(p, req, &ini).err()
}

/// Everything but /cgi-bin/api is a static panel file: GET or HEAD, with no body. Anything else is
/// answered on the headers alone (405 with Allow: GET, HEAD; 413 for a body, 411 / 400 for a
/// chunked or bad length) and its body is never read: a POST to any path with a 16 MiB
/// Content-Length used to be read whole before the 405 (bughunt #1).
///
/// HEAD (r12 review): allowed like GET and answered with the same status and headers (the same
/// Content-Length) and no body (http.rs write_response). NetProxy serves its panel for GET and
/// HEAD alike without the secret (httpapi/server.go:316-318) through http.ServeContent
/// (httpapi/panel.go:56), which gives HEAD the GET headers without the body; a static file has no
/// side effect, so HEAD is safe here, unlike on the API (access, API-10). Every other method still
/// goes nowhere near a handler.
fn static_gate(req: &Request) -> Option<Response> {
    if req.method != "GET" && req.method != "HEAD" {
        let mut r = Response::new("405 Method Not Allowed", "text/plain", b"method not allowed\n".to_vec());
        r.headers.push(("Allow", "GET, HEAD".into()));
        return Some(r);
    }
    match crate::http::body_len(req) {
        Ok(0) => None,
        Ok(_) => Some(Response::new("413 Payload Too Large", "text/plain", b"no body on static files\n".to_vec())),
        Err(e) => e.answer(),
    }
}

/// Ok(token) when the request may use the API
fn access(p: &Paths, req: &Request, ini: &Ini) -> Result<String, Response> {
    // r13 http-review #8: the port serve listens on (fixed when it bound it), or read the way
    // serve reads it (web::port_of: 1-65535, else the default), never an untruncated WEB_PORT
    let port = crate::http::serving_port().unwrap_or_else(|| crate::web::port_of(ini));
    if !host_ok(req.header("Host").unwrap_or(""), port) {
        return Err(fail("bad host", "403 Forbidden"));
    }
    if let Some(o) = req.header("Origin").filter(|o| !o.is_empty()) {
        if !origin_ok(o, port) {
            return Err(fail("bad origin", "403 Forbidden"));
        }
    }
    let tok = token(p);
    let given = req.header("X-Token").unwrap_or("");
    check_token(&tok, given, crate::http::held_full())?;
    // API-10: HEAD used to run the GET action (an update check, an eBPF probe) and drop the
    // answer. NetProxy's management API does not take HEAD either, and in the same order: Host,
    // then the secret (401 without it, server.go:320-324), then HEAD answered 405 with the
    // route's Allow before any handler runs (server.go:326-329, unmatched :119-135; its test
    // TestHeadNeverEntersResourcesOrEvents, server_test.go:274). Kept as it is (r12 review); the
    // answer to a HEAD carries no body (http.rs).
    //
    // r12 interface review A4: every method other than GET and POST the same way (PUT / DELETE /
    // PATCH / OPTIONS with the token used to run as a GET). NetProxy answers a method its route
    // does not take 405 with the route's Allow (server.go:119-135, reached for HEAD at :326-329
    // and for any other unmatched method through its mux); here the one route takes GET, POST.
    // Checked on the headers (gate), so such a request's body is never read.
    if req.method != "GET" && req.method != "POST" {
        let mut r = fail("method not allowed", "405 Method Not Allowed");
        r.headers.push(("Allow", "GET, POST".into()));
        return Err(r);
    }
    Ok(tok)
}

/// The Host of a panel request: 127.0.0.1 or localhost with the panel's port; on port 80 also
/// without it, as browsers send it (r13 http-review #8; NetProxy adds the ":80" a Host on port
/// 80 leaves out before comparing it, httpapi/server.go:285-287)
fn host_ok(host: &str, port: u16) -> bool {
    let ok = |h: &str| h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}");
    ok(host) || (port == 80 && (host == "127.0.0.1" || host == "localhost"))
}

/// An Origin the panel sends: http:// and a Host [`host_ok`] takes (browsers leave :80 out)
fn origin_ok(origin: &str, port: u16) -> bool {
    origin.strip_prefix("http://").is_some_and(|h| host_ok(h, port))
}

/// The token check (r13 http-review #1). The token is compared first, in constant time, and the
/// right one always passes: the held-back answers at their cap used to turn every request away
/// with 503 before the token was looked at, so any local app sending ~32 wrong guesses a second
/// kept the panel itself out (and api() re-running the check after the body was read could
/// still flip a request the gate had let through to 503). A wrong token is held back 1 s
/// (http.rs answer_held, outside the connection slots); with MAX_HELD of them already waiting
/// it gets 503 + Retry-After at once instead of one more held thread. NetProxy answers a wrong
/// secret 401 at once with no cap or wait (httpapi/server.go:320-324); the wait is this
/// project's own (bughunt2 #8), and the 503 gives a guesser nothing NetProxy's 401 would not.
fn check_token(tok: &str, given: &str, held_full: bool) -> Result<(), Response> {
    if !tok.is_empty() && ct_eq(given.as_bytes(), tok.as_bytes()) {
        return Ok(());
    }
    if held_full {
        let mut r = fail("忙，请稍后重试", "503 Service Unavailable");
        r.headers.push(("Retry-After", "1".into()));
        return Err(r);
    }
    // held back 1 s against guessing; http.rs waits it out after the connection slot is given
    // back (bughunt2 #8: the sleep here used to hold one of the connection slots)
    let mut r = fail("需要密码（token）", "401 Unauthorized");
    r.delay = WRONG_TOKEN_DELAY;
    Err(r)
}

fn api(p: &Paths, req: &Request) -> R {
    let ini = Ini::load(&p.dir.join("settings.ini"));
    // ---- access checks (also made by http.rs before the body is read: gate)
    let tok = access(p, req, &ini)?;
    let a = qs(&req.query, "a");
    let id = qs(&req.query, "id");
    if !id.is_empty() && !valid_id(&id) {
        return Err(bad("bad id"));
    }
    // the trigger every child this request runs logs (service / ebpf state changes)
    let op = qs(&req.query, "op");
    crate::util::set_caller(&if op.is_empty() { format!("api:{a}") } else { format!("api:{a}:{op}") });
    let c = Ctx { p, req, ini, tok, id };
    match a.as_str() {
        "status" => status(&c),
        "core" => core(&c),
        "profiles" => Ok(json("200 OK", profiles_list(p))),
        "profile_add" => profile_add(&c),
        "profile_update" => profile_update(&c),
        "profile_delete" => profile_delete(&c),
        "profile_select" => profile_select(&c),
        "profile_get" => profile_get(&c),
        "profile_set" => profile_set(&c),
        "profile_yaml" => profile_yaml(&c),
        "rules" => rules(&c),
        "script" => script(&c),
        "groups" => groups(&c),
        "options" => options(&c),
        "settings" => settings(&c),
        "apps" => Ok(json("200 OK", apps(p))),
        "apply" => {
            c.post_only()?;
            let _g = lock!(c);
            Ok(ok(&c.apply_json()))
        }
        "revisions" => revisions(&c),
        "kitecn_update" => kitecn_update(&c),
        "appicon" => appicon(&c),
        "groupicon" => groupicon(&c),
        "update" => update(&c),
        "logs" => logs(&c),
        "resources" => Ok(json("200 OK", resources(p))),
        "diag" => diag(&c),
        "ebpf_diag" => ebpf_diag(&c),
        "mode" => mode(&c),
        _ => Err(fail("unknown action", "404 Not Found")),
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

// ------------------------------------------------------------------ status
fn status(c: &Ctx) -> R {
    let p = c.p;
    let pid = crate::util::core_alive(p);
    let sv = crate::supervisor::state();
    let me = std::process::id();
    let wd = if sv.supervising { format!("running pid {me}") } else { "stopped".into() };
    let up = if crate::updater::active() { format!("running pid {me}") } else { "stopped".into() };
    let cur = current_id(p);
    let (mode, name) = if cur.is_empty() {
        ("legacy".to_string(), String::new())
    } else {
        let m = read_text(&p.prof.join(&cur).join("meta")).unwrap_or_default();
        (kv_get(&m, "mode").unwrap_or_default(), kv_get(&m, "name").unwrap_or_default())
    };
    let ver = read_text(&p.module_prop).and_then(|t| kv_get(&t, "version")).unwrap_or_default();
    let le = {
        let raw = read_text(&p.run.join("last_error")).unwrap_or_default();
        if raw.is_empty() {
            String::new()
        } else {
            let mut r = redact(&raw, &c.tok);
            let mut cut = r.len().min(500);
            while !r.is_char_boundary(cut) {
                cut -= 1;
            }
            r.truncate(cut);
            while r.ends_with('\n') {
                r.pop();
            }
            r
        }
    };
    Ok(json(
        "200 OK",
        format!(
            "{{\"running\":{},\"pid\":{},\"version\":{},\"dataplane\":\"ebpf\",\"controllerPort\":{},\"current\":{},\"currentName\":{},\"mode\":{},\"lastError\":{},\"dnsMode\":{{\"local\":{},\"shared\":{}}},\"watchdog\":{},\"updater\":{},\"fake6\":{},\"wifiPolicy\":{},\"localPlane\":{{\"setting\":{}}},\"configAt\":{}}}",
            pid.is_some(),
            pid.unwrap_or(0),
            json_str(&ver),
            c.ini.controller_port(),
            json_str(&cur),
            json_str(&name),
            json_str(&mode),
            json_str(&le),
            // the saved eBPF DNS preference per path (was dnsHijack, DNS_HIJACK; gen projects off
            // while the actual mode is direct)
            json_str(&c.ini.get("EBPF_LOCAL_DNS_MODE")),
            json_str(&c.ini.get("EBPF_SHARED_DNS_MODE")),
            json_str(&wd),
            json_str(&up),
            crate::fake6::status_json(&c.ini),
            // Wi-Fi policy (docs/ebpf-config.md §12.4): enabled, mode, wifi, ssid, active,
            // defaultMode, note (wifipolicy.rs)
            crate::wifipolicy::status_json(p, &c.ini),
            // EBPF_LOCAL_DATA_PLANE (socket_assign / cgroup); what the kernel makes of it is in
            // ?a=ebpf_diag (the kited-era state from GET /ebpf is gone)
            json_str(&c.ini.get("EBPF_LOCAL_DATA_PLANE")),
            // when the running profile was last generated: the panel reads groups / mode again
            mtime(&p.run.join("profile.gen.yaml")).unwrap_or(0)
        ),
    ))
}

// ------------------------------------------------------------------ core
fn core(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    let op = c.q("op");
    if !matches!(op.as_str(), "start" | "stop" | "restart") {
        return Err(bad("bad op"));
    }
    let l = if op == "stop" { Limit::Stop } else { Limit::Start };
    let o = run_service(c.p, &[op.as_str()], true, l);
    if o.timed_out {
        crate::updater::wake();
        let what = match op.as_str() {
            "stop" => "停止核心",
            "start" => "启动核心",
            _ => "重启核心",
        };
        return Err(timeout(what, l));
    }
    let all = format!("{}{}", o.stdout, o.stderr);
    let r = redact(&all, &c.tok);
    let msg: String = tail_lines(&r, 4).split('\n').map(|l| format!("{l} ")).collect();
    let msg = if r.trim().is_empty() { String::new() } else { msg };
    let st = match crate::util::core_alive(c.p) {
        Some(pid) => format!("running pid {pid}"),
        None => {
            // the stub-friendly path: ask `service status` like the CGI asked concord.sh
            let s = run_service(c.p, &["status"], true, Limit::Quick).stdout;
            let s = s.trim_end().to_string();
            if s.is_empty() {
                "stopped".into()
            } else {
                s
            }
        }
    };
    crate::updater::wake();
    if o.code == 0 {
        Ok(ok(&format!("\"status\":{},\"message\":{}", json_str(&st), json_str(&msg))))
    } else {
        let m = if msg.is_empty() {
            format!("concordd service {op} 失败（退出码 {}，没有输出）", o.code)
        } else {
            msg
        };
        Err(fail(&m, "500 Internal Server Error"))
    }
}

// ------------------------------------------------------------------ profiles
fn profiles_list(p: &Paths) -> String {
    crate::profile::list_json(p)
}

/// r13 #1: a write inside a transaction failed (a profile command stopped half way): every file of
/// the transaction goes back and the command's own error is the answer; a 500 when they could not
/// be put back
fn txn_step<T>(c: &Ctx, txn: &Txn, r: Result<T, Response>) -> Result<T, Response> {
    r.map_err(|e| match txn.restore_disk() {
        Ok(()) => e,
        Err(re) => {
            crate::util::log(c.p, "concordd", &format!("profile write failed and the files were not put back: {re}"));
            fail(&format!("写入配置失败，且恢复原文件失败：{re}"), "500 Internal Server Error")
        }
    })
}

/// r13 #1: the answer of a profile change whose apply did not keep it: the files are back (and the
/// runtime as [`Txn::finish`] says), so the change did not happen: a 500 with ok:false, the undo
/// message as the error, the apply's own line as the detail, and the undo (restored, runtime,
/// runtime_error) and apply objects as a=settings gives them. NetProxy host/config.go:325-326: an
/// apply error rolls the transaction back and is the request's error (rollbackConfigApply returns
/// the cause, httpapi/response.go:15-18,44-48 answers it as a failure, 500)
fn undone(u: &Undo, a: &Applied) -> Response {
    let detail = format!("{} {}", a.state, a.message).trim().to_string();
    json(
        "500 Internal Server Error",
        format!(
            "{{\"ok\":false,\"error\":{},\"detail\":{},{},{}}}",
            json_str(&u.message),
            json_str(&detail),
            u.json(),
            a.json()
        ),
    )
}

/// r13 #1: `service apply` inside `txn`: Ok(the apply object) when the change stays; Err(500,
/// [`undone`]) when it was put back; Err(500) when it could not be ([`Txn::finish`])
fn apply_in(c: &Ctx, txn: &Txn) -> Result<String, Response> {
    let mut a = c.apply_run();
    match txn.finish(c, &mut a)? {
        None => Ok(a.json()),
        Some(u) => Err(undone(&u, &a)),
    }
}

/// the download budget of one subscription (CONCORDD_LIMIT_DOWNLOAD)
fn download_deadline() -> std::time::Instant {
    std::time::Instant::now() + Limit::Download.dur()
}

/// a=profile_add. r13 #3: a URL profile is downloaded before the state lock is taken (BUG-8,
/// updater.rs run_profile: downloads never hold it), then written under it. r13 #1: when the new
/// profile becomes the current one (the first profile) it is applied inside a transaction
/// (profiles/order, profiles/current, the new directory): an apply that does not keep it removes
/// the profile again and answers 500 (NetProxy host/config.go:325-326).
fn profile_add(c: &Ctx) -> R {
    c.post_only()?;
    let (name, mode, kind) = (c.q("name"), c.q("mode"), c.q("kind"));
    let fetched = if kind == "yaml" {
        None
    } else {
        let (url, f) = crate::profile::fetch_new(c.p, &mode, &c.first_line_body(), download_deadline())
            .map_err(|e| c.profile_err(&e))?;
        Some((url, f))
    };
    let _g = lock!(c);
    let (order, current) = (c.p.prof.join("order"), c.p.prof.join("current"));
    let mut txn = Txn::begin(c, &[order.as_path(), current.as_path()])?;
    let r = match fetched {
        None => c.profiles(&["add-yaml", &name, &mode], Some(&c.req.body)),
        Some((url, f)) => crate::profile::commit_new(c.p, &name, &mode, &url, f)
            .map(|d| c.profile_done(d))
            .map_err(|e| c.profile_err(&e)),
    };
    let id = txn_step(c, &txn, r)?;
    crate::updater::wake();
    if !(valid_id(&id) && current_id(c.p) == id) {
        return Ok(ok(&format!("\"id\":{}", json_str(&id))));
    }
    txn.created(&c.p.prof.join(&id));
    let extra = apply_in(c, &txn)?;
    Ok(ok(&format!("\"id\":{},{extra}", json_str(&id))))
}

/// a=profile_update with an id. r13 #3: downloaded without the state lock (profile::fetch_update,
/// as the auto update does, updater.rs run_profile), written under it (commit_update refuses when
/// the profile was deleted or given another address meanwhile). r13 #1: the profile's directory is
/// snapshotted first; a write that stops half way, or an apply of the current profile that does
/// not keep the update, puts it back (500, [`undone`]).
fn profile_update_one(c: &Ctx) -> R {
    let f = crate::profile::fetch_update(c.p, &c.id, download_deadline()).map_err(|e| c.profile_err(&e))?;
    let _g = lock!(c);
    if !valid_id(&c.id) {
        return Err(c.profile_err("配置不存在"));
    }
    let txn = Txn::begin(c, &[])?.dir(&c.p.prof.join(&c.id))?;
    let r = crate::profile::commit_update(c.p, &c.id, f).map_err(|e| c.profile_err(&e));
    let w = txn_step(c, &txn, r)?;
    if !w.is_empty() {
        crate::util::log(c.p, "profile", &redact(&w, &c.tok));
    }
    crate::updater::wake();
    if current_id(c.p) == c.id {
        return Ok(ok(&apply_in(c, &txn)?));
    }
    Ok(ok(""))
}

/// A2-1 (r14): the updater's write of the current profile's new subscription, in the transaction
/// profile_update_one uses (r13 #1): the profile directory as it was, the update written, applied;
/// an apply that does not keep it puts the directory back (and the runtime as [`Txn::finish`]
/// says). Ok(the update's warning) when the new subscription stays; Err(why) when it was put back
/// or could not be written (the caller counts it as a failed update and retries it). NetProxy
/// host/catalog_runtime.go:170-192 ProviderCommitGuard / validateCandidate: a candidate the
/// runtime configuration rejects is an update failure and is never committed
/// (subscription/update.go:288-299 updateFailureLocked keeps the old provider); concord only finds
/// out by applying it, so the commit is undone instead. The caller holds the state lock.
pub(crate) fn updater_commit_current(p: &Paths, id: &str, f: crate::profile::Fetched) -> Result<String, String> {
    let req = Request { method: "POST".into(), path: "/".into(), query: String::new(), headers: vec![], body: vec![] };
    let c = Ctx { p, req: &req, ini: Ini::load(&p.dir.join("settings.ini")), tok: token(p), id: id.to_string() };
    let said = |r: Response| -> String {
        let b = String::from_utf8_lossy(&r.body).into_owned();
        crate::json::parse(&b)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or(b)
    };
    let txn = Txn::of(&[], c.running()).map_err(|(n, e)| format!("无法读取 {n}：{e}"))?;
    let txn = txn.dir(&p.prof.join(id)).map_err(said)?;
    let w = match crate::profile::commit_update(p, id, f) {
        Ok(w) => w,
        Err(e) => {
            return Err(match txn.restore_disk() {
                Ok(()) => e,
                Err(re) => format!("{e}；且恢复原文件失败：{re}"),
            })
        }
    };
    let mut a = c.apply_run();
    match txn.finish(&c, &mut a) {
        Ok(None) => Ok(w),
        Ok(Some(u)) => Err(format!("{}（{} {}）", u.message, a.state, a.message).replace(" ）", "）")),
        Err(r) => Err(said(r)),
    }
}

/// r13 #4: one subscription of an update-all as the answer lists it
fn all_result(id: &str, name: &str, err: Option<&str>) -> String {
    match err {
        None => format!("{{\"id\":{},\"name\":{},\"ok\":true}}", json_str(id), json_str(name)),
        Some(e) => {
            format!("{{\"id\":{},\"name\":{},\"ok\":false,\"error\":{}}}", json_str(id), json_str(name), json_str(e))
        }
    }
}

/// a=profile_update without an id (update-all). r13 #3: every subscription is downloaded before
/// the state lock is taken (profile::fetch_all), then written under it. r13 #4: each one stands
/// on its own, as NetProxy's UpdateAllSubscriptions (host/subscriptions.go:248-260: every group
/// updated and persisted by itself, the failures collected): a failed download no longer stops
/// the current profile's new content from being applied. Only the current profile is applied,
/// inside a transaction over its directory (r13 #1): an apply that does not keep it puts that
/// profile back. The answer lists every subscription (`results`: id, name, ok, error) with the
/// apply; any failure makes it a 500 with ok:false and "成功 N 个，失败 M 个" as the error
/// (NetProxy host/subscriptions.go:261-279: the summary with updated / failed).
fn profile_update_all(c: &Ctx) -> R {
    let items = crate::profile::fetch_all(c.p);
    let _g = lock!(c);
    let cur = current_id(c.p);
    let mut results = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let mut cur_txn: Option<Txn> = None;
    for it in items {
        let d = c.p.prof.join(&it.id);
        let r = it.fetched.and_then(|f| {
            let txn = Txn::of(&[], c.running()).map_err(|(n, e)| format!("无法读取 {n}：{e}"))?;
            let txn = txn.dir(&d).map_err(|_| "无法读取当前的配置文件，没有更新".to_string())?;
            match crate::profile::commit_update(c.p, &it.id, f) {
                Ok(w) => Ok((txn, w)),
                Err(e) => Err(match txn.restore_disk() {
                    Ok(()) => e,
                    Err(re) => format!("{e}；且恢复原文件失败：{re}"),
                }),
            }
        });
        match r {
            Ok((txn, w)) => {
                if !w.is_empty() {
                    crate::util::log(c.p, "profile", &redact(&format!("{}: {w}", it.name), &c.tok));
                }
                if it.id == cur {
                    cur_txn = Some(txn);
                }
                results.push(all_result(&it.id, &it.name, None));
            }
            Err(e) => {
                let e = redact(&e, &c.tok).replace('\n', " ");
                failed.push(format!("{}: {e}", it.name));
                results.push(all_result(&it.id, &it.name, Some(&e)));
            }
        }
    }
    crate::updater::wake();
    let n_ok = results.len() - failed.len();
    let list = format!("\"results\":[{}]", results.join(","));
    // the current profile was written: applied, put back when the apply does not keep it
    let (apply, undo) = match &cur_txn {
        None => (String::new(), None),
        Some(txn) => {
            let mut a = c.apply_run();
            let u = txn.finish(c, &mut a)?;
            (a.json(), u.map(|u| (u, a)))
        }
    };
    if failed.is_empty() && undo.is_none() {
        let extra = if apply.is_empty() { list } else { format!("{list},{apply}") };
        return Ok(ok(&extra));
    }
    let mut msg = format!("订阅更新：成功 {n_ok} 个，失败 {} 个", failed.len());
    let mut detail = failed.join("；");
    let mut tail = String::new();
    match &undo {
        Some((u, a)) => {
            msg.push_str(&format!("；当前配置{}", u.message));
            let line = format!("{} {}", a.state, a.message).trim().to_string();
            detail = if detail.is_empty() { line } else { format!("{detail}；{line}") };
            tail = format!(",{}", u.json());
        }
        None if !apply.is_empty() => msg.push_str("；当前配置已应用"),
        None => {}
    }
    if !apply.is_empty() {
        tail.push_str(&format!(",{apply}"));
    }
    Err(json(
        "500 Internal Server Error",
        format!("{{\"ok\":false,\"error\":{},\"detail\":{},{list}{tail}}}", json_str(&msg), json_str(&detail)),
    ))
}

fn profile_update(c: &Ctx) -> R {
    c.post_only()?;
    if c.id.is_empty() {
        profile_update_all(c)
    } else {
        profile_update_one(c)
    }
}

/// a=profile_delete. r13 #1: the delete of the current profile is applied inside a transaction
/// (its directory, profiles/order, profiles/current): an apply that does not keep it brings the
/// profile back as it was and answers 500 (NetProxy host/config.go:325-326)
fn profile_delete(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    c.need_id()?;
    let was = current_id(c.p);
    if !(valid_id(&c.id) && was == c.id) {
        c.profiles(&["delete", &c.id], None)?;
        crate::updater::wake();
        return Ok(ok(""));
    }
    let (order, current) = (c.p.prof.join("order"), c.p.prof.join("current"));
    let txn = Txn::begin(c, &[order.as_path(), current.as_path()])?.dir(&c.p.prof.join(&c.id))?;
    let r = c.profiles(&["delete", &c.id], None);
    txn_step(c, &txn, r)?;
    crate::updater::wake();
    Ok(ok(&apply_in(c, &txn)?))
}

/// a=profile_select. r13 #1: profiles/current is snapshotted first; an apply that does not keep
/// the switch puts it back (and the runtime, [`Txn::finish`]) and answers 500 instead of 200 with
/// the new profile left selected (NetProxy host/config.go:325-326)
fn profile_select(c: &Ctx) -> R {
    c.post_only()?;
    let _g = lock!(c);
    c.need_id()?;
    let current = c.p.prof.join("current");
    let txn = Txn::begin(c, &[current.as_path()])?;
    let r = c.profiles(&["select", &c.id], None);
    txn_step(c, &txn, r)?;
    Ok(ok(&apply_in(c, &txn)?))
}

fn profile_get(c: &Ctx) -> R {
    c.need_id()?;
    let d = c.p.prof.join(&c.id);
    if !d.is_dir() {
        return Err(bad("配置不存在 "));
    }
    Ok(json("200 OK", format!("{{\"ok\":true,\"url\":{}}}", json_str(&cat(&d.join("url"))))))
}

/// a=profile_set. r13 #6: every field is checked before the first write (profile::check_set,
/// check_url), so a bad interval no longer leaves a new name written; the writes run inside a
/// transaction over the profile's meta and url: one that fails puts both back, and a mode change
/// of the current profile whose apply does not keep it puts them back too (r13 #1, 500). NetProxy
/// subscription/edit.go:75-110 (Edit validates every field, ValidateSettings, before it writes the
/// metadata once) and host/config.go:325-326.
///
/// A2-5 (r14): a new URL is downloaded at once (NetProxy subscription/edit.go:137-141: a changed
/// URL sets requiresUpdate; host/subscriptions.go:142-162: EditSubscription saves the settings,
/// then worker.UpdateGroup, and "更新失败不撤销已保存的订阅设置"). The download runs before the
/// state lock (r13 #3, as profile_update_one); the settings are then saved in their own
/// transaction, and the new subscription written in a second one over the profile directory as
/// saved, applied when it is the current profile (one apply: the settings' own apply is left to
/// it). A failed download, a write that stops or an apply that does not keep the subscription
/// leaves the saved settings in place (only the subscription is put back): 500 with ok:false,
/// saved:true, "设置已保存，但…" as the error.
fn profile_set(c: &Ctx) -> R {
    c.post_only()?;
    c.need_id()?;
    let d = c.p.prof.join(&c.id);
    if !(valid_id(&c.id) && d.is_dir()) {
        return Err(c.profile_err("配置不存在"));
    }
    let (n, m, iv) = (c.q("name"), c.q("mode"), c.q("interval"));
    for (k, v) in [("name", &n), ("mode", &m), ("interval", &iv)] {
        if !v.is_empty() {
            crate::profile::check_set(k, v).map_err(|e| c.profile_err(&e))?;
        }
    }
    let fl = c.first_line_body();
    let new_url = String::from_utf8_lossy(&fl).trim_end_matches('\n').to_string();
    if fl.len() > 1 {
        crate::profile::check_url(&new_url).map_err(|e| c.profile_err(&e))?;
    }
    // A2-5: the new address, downloaded without the state lock
    let changed = fl.len() > 1 && cat(&d.join("url")).lines().next().unwrap_or("") != new_url;
    let fetched =
        if changed { Some(crate::profile::fetch_update_url(c.p, &c.id, &new_url, download_deadline())) } else { None };
    let _g = lock!(c);
    if !(valid_id(&c.id) && d.is_dir()) {
        return Err(c.profile_err("配置不存在"));
    }
    let (meta, url) = (d.join("meta"), d.join("url"));
    let txn = Txn::begin(c, &[meta.as_path(), url.as_path()])?;
    for (k, v) in [("name", &n), ("mode", &m), ("interval", &iv)] {
        if !v.is_empty() {
            let r = c.profiles(&["set", &c.id, k, v], None);
            txn_step(c, &txn, r)?;
        }
    }
    if fl.len() > 1 {
        let r = c.profiles(&["set-url", &c.id], Some(&fl));
        txn_step(c, &txn, r)?;
    }
    crate::updater::wake();
    let current = current_id(c.p) == c.id;
    let f = match fetched {
        None => {
            if !m.is_empty() && current {
                return Ok(ok(&apply_in(c, &txn)?));
            }
            return Ok(ok(""));
        }
        Some(Ok(f)) => f,
        Some(Err(e)) => {
            // the settings stay; the mode change of the current profile is still applied
            let apply = if !m.is_empty() && current { Some(apply_in(c, &txn)?) } else { None };
            return Err(saved_but(&format!("拉取新订阅失败：{}", redact(&e, &c.tok)), "", apply.as_deref()));
        }
    };
    // the subscription from the new address, over the directory as just saved
    let txn = Txn::begin(c, &[])?.dir(&d)?;
    let w = match crate::profile::commit_update(c.p, &c.id, f) {
        Ok(w) => w,
        Err(e) => {
            let back = match txn.restore_disk() {
                Ok(()) => String::new(),
                Err(re) => format!("；且恢复原文件失败：{re}"),
            };
            return Err(saved_but(&format!("写入新订阅失败：{e}{back}"), "", None));
        }
    };
    if !w.is_empty() {
        crate::util::log(c.p, "profile", &redact(&w, &c.tok));
    }
    if !current {
        return Ok(ok(""));
    }
    let mut a = c.apply_run();
    match txn.finish(c, &mut a)? {
        None => Ok(ok(&a.json())),
        Some(u) => {
            let msg = u.message.replace("已恢复原设置（本次修改未保存）", "已恢复原订阅内容");
            let detail = format!("{} {}", a.state, a.message).trim().to_string();
            Err(saved_but(&format!("新订阅{msg}"), &detail, Some(&format!("{},{}", u.json(), a.json()))))
        }
    }
}

/// A2-5 (r14): a=profile_set saved the settings but the new subscription did not come in
/// (NetProxy host/subscriptions.go:158-161: Persisted stays true with the update's error): 500
/// with ok:false, saved:true, the cause after "设置已保存，但", and the apply / undo objects
fn saved_but(cause: &str, detail: &str, extra: Option<&str>) -> Response {
    let extra = extra.filter(|x| !x.is_empty()).map(|x| format!(",{x}")).unwrap_or_default();
    json(
        "500 Internal Server Error",
        format!(
            "{{\"ok\":false,\"saved\":true,\"error\":{},\"detail\":{}{extra}}}",
            json_str(&format!("设置已保存，但{cause}")),
            json_str(detail)
        ),
    )
}

/// fix14-2 #2: the files of profile `dir` a put-yaml / put-rules / put-script writes (put-yaml
/// also copies config.yaml to config.bak and stamps meta; put-script with a URL writes script_url
/// then downloads script.js)
fn profile_files(dir: &Path, op: &str) -> Vec<PathBuf> {
    let names: &[&str] = match op {
        "put-yaml" => &["config.yaml", "config.bak", "meta"],
        "put-rules" => &["rules"],
        "put-script" => &["script.js", "script_url"],
        _ => &[],
    };
    names.iter().map(|n| dir.join(n)).collect()
}

/// a=profile_yaml / rules / script POST. fix14-2 #2: an edit of the profile the core runs is the
/// same transaction as a=settings / a=options: the files it writes are snapshotted first, put back
/// when the write stops half way or the apply does not keep it (REJECTED / ERROR / a timeout before
/// the core took it), with the runtime as [`Txn::finish`] says. NetProxy host/config.go:254-257
/// (beginConfigApply before any write), :325-326 (an apply error → rollbackConfigApply),
/// config_transaction.go:361-400 (disk first, then the runtime). An edit of another profile is not
/// applied and stays a plain write, as before.
fn post_then_apply(c: &Ctx, args: &[&str]) -> R {
    let _g = lock!(c);
    if !(valid_id(&c.id) && current_id(c.p) == c.id) {
        c.profiles(args, Some(&c.req.body))?;
        return Ok(ok(""));
    }
    let files = profile_files(&c.p.prof.join(&c.id), args.first().copied().unwrap_or(""));
    let refs: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    let txn = Txn::begin(c, &refs)?;
    // a write that stopped half way (put-yaml: config.bak copied, config.yaml not written)
    let r = c.profiles(args, Some(&c.req.body));
    txn_step(c, &txn, r)?;
    let mut a = c.apply_run();
    if args.first() == Some(&"put-script") {
        script_not_run_is_failure(&mut a);
    }
    let undo = txn.finish(c, &mut a)?;
    Ok(ok(&undo_extra(undo, &a)))
}

/// A2-4 (r14): a script saved on the current profile that the generator could not run (it
/// applied the profile without it: "覆写脚本未执行（why），配置照常应用" after OK / SAVED) is a
/// failed save, not a success: the apply is turned into ERROR "覆写脚本执行失败：why", so
/// [`Txn::finish`] puts the old script back and the runtime with it (a hot reload that was taken
/// ran the profile without the script: "affected", re-applied with the old one). 推断 — NetProxy
/// has no override script; its nearest, a user-written config edit, is validated before it is
/// kept and a failure is the request's error (host/config.go:183-197 validateSingBoxTree,
/// :325-326 an apply error rolls back). A script that breaks later (an auto update, another
/// change) still applies the profile without it, as before.
fn script_not_run_is_failure(a: &mut Applied) {
    if !a.kept() {
        return;
    }
    let Some(i) = a.message.find(crate::gen::SCRIPT_NOT_RUN) else { return };
    let rest = &a.message[i + crate::gen::SCRIPT_NOT_RUN.len()..];
    let why = rest.strip_prefix('（').and_then(|r| r.rsplit_once("），")).map(|(w, _)| w).unwrap_or("").trim();
    a.message = if why.is_empty() {
        "覆写脚本执行失败".to_string()
    } else {
        format!("覆写脚本执行失败：{why}")
    };
    a.state = "ERROR".into();
    if a.phase == "committed" {
        a.phase = "affected".into();
    }
}

fn profile_yaml(c: &Ctx) -> R {
    c.need_id()?;
    if c.req.method == "POST" {
        return post_then_apply(c, &["put-yaml", &c.id]);
    }
    let d = c.p.prof.join(&c.id);
    let body = if d.is_dir() { fs::read(d.join("config.yaml")).unwrap_or_default() } else { Vec::new() };
    Ok(out("200 OK", "text/plain; charset=utf-8", body))
}

fn rules(c: &Ctx) -> R {
    c.need_id()?;
    if c.req.method == "POST" {
        return post_then_apply(c, &["put-rules", &c.id]);
    }
    let d = c.p.prof.join(&c.id);
    Ok(text(if d.is_dir() { cat(&d.join("rules")) } else { String::new() }))
}

fn script(c: &Ctx) -> R {
    c.need_id()?;
    if c.req.method == "POST" {
        let u = c.q("url");
        return post_then_apply(c, &["put-script", &c.id, &u]);
    }
    let d = c.p.prof.join(&c.id);
    if !d.is_dir() {
        return Err(bad("配置不存在 "));
    }
    Ok(json(
        "200 OK",
        format!(
            "{{\"ok\":true,\"code\":{},\"url\":{}}}",
            json_str(&cat(&d.join("script.js"))),
            json_str(&cat(&d.join("script_url")))
        ),
    ))
}

fn groups(c: &Ctx) -> R {
    c.need_id()?;
    match crate::profile::groups_json(c.p, &c.id) {
        Ok(j) => Ok(json("200 OK", j)),
        Err(e) => Err(bad(&format!("{e} "))),
    }
}

// ------------------------------------------------------------------ options / settings
fn options(c: &Ctx) -> R {
    let of = c.p.ovr.join("options");
    if c.req.method == "POST" {
        let _g = lock!(c);
        let b = c.body_text().replace('\r', "");
        let field = |k: &str| -> String {
            b.lines()
                .filter_map(|l| {
                    let mut f = l.split('=');
                    (f.next() == Some(k)).then(|| f.next().unwrap_or("").to_string())
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (lv, v6, sn, sd) = (field("LOG_LEVEL"), field("IPV6"), field("SNIFFER"), field("SUB_DNS"));
        if !matches!(lv.as_str(), "silent" | "error" | "warning" | "info" | "debug" | "") {
            return Err(bad("bad log level"));
        }
        // API-5: SUB_DNS (a settings.ini bool) was ignored when it was neither 0 nor 1. A2 (r12):
        // each switch on its own is "", "0" or "1" (the joined check let IPV6=11 / SNIFFER=10 through)
        if ![&v6, &sn, &sd].iter().all(|v| options_bool(v)) {
            return Err(bad("bad value"));
        }
        let body = format!(
            "LOG_LEVEL={lv}\nIPV6={}\nSNIFFER={}\n",
            if v6.is_empty() { "0" } else { &v6 },
            if sn.is_empty() { "1" } else { &sn }
        );
        // API-5: the same transaction as a=settings (decision: docs/open-questions.md "apply 事务"):
        // both files snapshotted, the write checked first (d6, NetProxy config.go:169-197), put
        // back with the runtime when the apply does not keep it, a failed write an error
        let sp = c.p.dir.join("settings.ini");
        let sd_line: Vec<(String, String)> =
            if sd.is_empty() { Vec::new() } else { vec![("SUB_DNS".to_string(), sd.clone())] };
        let txn = Txn::begin(c, &[of.as_path(), sp.as_path()])?;
        let sd_changes = sd_line.iter().any(|(k, v)| changes_regen_key(&Ini::load(&sp), k, v));
        if sd_changes || read_text(&of).as_deref() != Some(body.as_str()) {
            check_before_save(c, &sp, &sd_line, Some(&body))?;
        }
        // fix14-2 #2: each write's error is the answer (500, both files put back, nothing applied);
        // override/ itself was created with its error ignored before
        if let Err(e) =
            fs::create_dir_all(&c.p.ovr).and_then(|()| crate::util::write_atomic(&of, body.as_bytes(), 0o600))
        {
            return Err(txn.write_failed("覆写选项 override/options", &e));
        }
        if sd_changes {
            if let Err(e) = ini_set(&sp, "SUB_DNS", &sd) {
                return Err(txn.write_failed("settings.ini（SUB_DNS）", &e));
            }
        }
        let mut a = c.apply_run();
        // r13 ⑤: an apply that was undone is an error answer, as in a=settings (undone_answer)
        if let Some(u) = txn.finish(c, &mut a)? {
            return Err(undone_answer(None, &u, &a));
        }
        return Ok(ok(&a.json()));
    }
    let o = read_text(&of).unwrap_or_default();
    let g = |k: &str| kv_get(&o, k).unwrap_or_default();
    let sd = c.ini.raw("SUB_DNS").unwrap_or("").to_string();
    // what the core really gets (gen.rs): an enabled eBPF path with IPv6 turns it on whatever IPV6
    // says; the panel shows the switch on and locked then (settings::core_ipv6)
    let (eff, forced) = crate::settings::core_ipv6(&g("IPV6"), &c.ini);
    let b01 = |b: bool| if b { "1" } else { "0" };
    Ok(json(
        "200 OK",
        format!(
            "{{\"LOG_LEVEL\":{},\"IPV6\":{},\"SNIFFER\":{},\"SUB_DNS\":{},\"IPV6_EFFECTIVE\":\"{}\",\"IPV6_BY_EBPF\":\"{}\"}}",
            json_str(&g("LOG_LEVEL")),
            json_str(&g("IPV6")),
            json_str(&g("SNIFFER")),
            json_str(&sd),
            b01(eff),
            b01(forced)
        ),
    ))
}

fn settings_get(ini: &Ini) -> String {
    let def = Def::get();
    let mut ed = Vec::new();
    for (k, v) in &def.virtuals {
        ed.push(format!("{}:{}", json_str(k), json_str(v)));
    }
    for k in def.keys.iter().filter(|k| k.edit) {
        ed.push(format!("{}:{}", json_str(&k.name), json_str(&ini.get(&k.name))));
    }
    let ro: Vec<String> = def
        .keys
        .iter()
        .filter(|k| k.ro)
        .map(|k| format!("{}:{}", json_str(&k.name), json_str(ini.raw(&k.name).unwrap_or(""))))
        .collect();
    format!("{{\"editable\":{{{}}},\"readonly\":{{{}}}}}", ed.join(","), ro.join(","))
}

fn settings(c: &Ctx) -> R {
    if c.req.method != "POST" {
        return Ok(json("200 OK", settings_get(&c.ini)));
    }
    let _g = lock!(c);
    let def = Def::get();
    let sp = c.p.dir.join("settings.ini");
    let b = c.body_text().replace('\r', "");
    let lines: Vec<(String, String)> = b
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| match l.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (l.to_string(), l.to_string()),
        })
        .filter(|(k, _)| !k.is_empty())
        .collect();
    // validate every line before writing any, so a bad value changes nothing
    for (k, v) in &lines {
        if def.virtual_value(k).is_some() {
            continue;
        }
        match def.key(k).filter(|d| d.edit) {
            None => return Err(bad(&format!("不能修改 {k}"))),
            Some(d) => def.validate(d, v).map_err(|e| bad(&e))?,
        }
    }
    // a write to the eBPF inbound's keys: the checks across keys (NetProxy validateEBPF, run when
    // the inbound section is saved: host/config_validation.go:25) on the settings as this write
    // would leave them, also before anything is written
    if lines.iter().any(|(k, _)| k.starts_with("EBPF_")) {
        let now = Ini::load(&sp);
        let after = |k: &str| match lines.iter().rev().find(|(x, _)| x == k) {
            Some((_, v)) => Some(v.clone()),
            None => now.raw(k).map(str::to_string),
        };
        crate::settings::validate_ebpf(&after).map_err(|e| bad(&e))?;
    }
    // d6 (user decision 2026-12-31): a write that changes a key the profile is made from (regen)
    // is saved only once the whole profile generates from the settings as it would leave them and
    // the core's check takes it; otherwise nothing is written and the error is the answer.
    // Reference: NetProxy's config save (host/config.go:169-197: the candidate in a temporary file,
    // validateInboundTree = Prepare + `sing-box check`, config_validation.go:20-41, before the
    // rename). Reason: a value each key accepts on its own can still fail the generation (Root
    // user / per-app conflicts, a cgroup path) or the core, and used to be saved and then fail
    // apply, leaving settings.ini and the running profile apart.
    // BUG-1 / N-4: what settings.ini holds before this write, put back when the apply of a regen
    // change does not keep it (below); a file that cannot be read stops the write here
    let txn = Txn::begin(c, &[sp.as_path()])?;
    if lines.iter().any(|(k, v)| changes_regen_key(&Ini::load(&sp), k, v)) {
        check_before_save(c, &sp, &lines, None)?;
    }
    let (mut changed, mut regen, mut upd, mut dpi) = (Vec::new(), false, false, false);
    for (k, v) in &lines {
        if let Some(fixed) = def.virtual_value(k) {
            // DATAPLANE: no-op since r8-fix29 (eBPF only); never written
            if v != fixed {
                dpi = true;
            }
            continue;
        }
        let d = def.key(k).expect("validated");
        let now = Ini::load(&sp);
        if now.raw(k).is_some() && now.get(k) == *v {
            continue;
        }
        if let Err(e) = ini_set(&sp, k, v) {
            // fix14-2 #6: the keys written before this one go back too (the before snapshot), a
            // 500 that says whether they did; nothing is applied
            return Err(txn.write_failed(&format!("settings.ini（{k}）"), &e));
        }
        changed.push(k.clone());
        regen |= d.regen;
        upd |= d.upd;
    }
    // a key the kite-ebpf listener is made from (regen): the profile is generated and applied, the
    // core closes the old listener and builds the new one (docs/ebpf-config.md §9); schema 6 has
    // no helper rules and no restart keys
    let mut applied = if regen { Some(c.apply_run()) } else { None };
    // BUG-1 / N-2 / N-3: an apply that did not keep the new settings (REJECTED, ERROR, a timeout
    // before the core took them) puts settings.ini back, then the running core (Txn::finish). The
    // decision and its NetProxy reference: docs/open-questions.md "apply 事务".
    // r13 ⑤: the undone write is an error answer (undone_answer): nothing of it stays, so nothing
    // is woken and the panel does not take it as saved
    if let Some(a) = applied.as_mut() {
        if let Some(u) = txn.finish(c, a)? {
            return Err(undone_answer(Some(""), &u, a));
        }
    }
    if upd {
        crate::updater::wake();
    }
    // the Wi-Fi policy reads WIFI_* itself: let it look again now (wifipolicy.rs)
    if changed.iter().any(|k| k.starts_with("WIFI_")) {
        crate::wifipolicy::wake();
    }
    let mut res = String::new();
    if dpi {
        res = "iptables 数据面已在 r8-fix29 移除，数据面固定为 eBPF（DATAPLANE 设置已忽略）".into();
    }
    let mut extra = format!("\"changed\":{},\"message\":{}", json_str(&changed.join(" ")), json_str(&res));
    if let Some(a) = applied {
        extra.push(',');
        extra.push_str(&a.json());
    }
    Ok(ok(&extra))
}

/// r13 ⑤: the answer of a=settings / a=options whose apply did not keep the write and was undone
/// (the files put back, the runtime as [`Txn::finish`] says): an error, `ok:false`, with what was
/// undone (`restored`, `runtime`, `runtime_error`) and the apply beside it. NetProxy answers a
/// transaction that was rolled back with the apply's error, never a success: host/config.go:325-326
/// (`配置应用失败` → rollbackConfigApply), config_transaction.go:337-359 (the cause is returned
/// whether the rollback succeeded or not), httpapi/response.go:15-18,44-48 (an error without its own
/// code is api.internal_error → 500). `changed` ("" for a=settings: nothing of the write stayed)
fn undone_answer(changed: Option<&str>, u: &Undo, a: &Applied) -> Response {
    let detail = format!("{} {}", a.state, a.message);
    let mut j = format!(
        "{{\"ok\":false,\"error\":{},\"message\":{},\"detail\":{}",
        json_str(&u.message),
        json_str(&u.message),
        json_str(detail.trim())
    );
    if let Some(ch) = changed {
        j.push_str(&format!(",\"changed\":{}", json_str(ch)));
    }
    j.push_str(&format!(",{},{}}}", u.json(), a.json()));
    json("500 Internal Server Error", j)
}

/// BUG-1: a file back to what it held before the write (NetProxy config_transaction.go:461-476
/// restoreConfigSnapshot); a file that was not there (N-4: only NotFound, [`snapshot`]) is
/// removed again
fn restore_file(sp: &Path, before: Option<&[u8]>) -> std::io::Result<()> {
    match before {
        Some(b) => crate::util::write_atomic(sp, b, 0o600),
        None => match fs::remove_file(sp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

/// a line of a settings write that changes a regen key's value (what `settings` then writes)
fn changes_regen_key(now: &Ini, k: &str, v: &str) -> bool {
    let def = Def::get();
    def.virtual_value(k).is_none() && def.key(k).is_some_and(|d| d.regen) && !(now.raw(k).is_some() && now.get(k) == v)
}

/// d6: the candidate settings.ini (run/settings.check.ini, the write applied the way `settings`
/// applies it) through `service check-settings`
///
/// API-5: `options`, the override/options a=options would write (run/options.check, the second
/// argument), checked with the settings
fn check_before_save(c: &Ctx, sp: &Path, lines: &[(String, String)], options: Option<&str>) -> Result<(), Response> {
    let def = Def::get();
    let cand = c.p.run.join("settings.check.ini");
    let ocand = c.p.run.join("options.check");
    let _ = fs::create_dir_all(&c.p.run);
    let text = read_text(sp).unwrap_or_default();
    let written = crate::util::write_atomic(&cand, text.as_bytes(), 0o600).is_ok()
        && lines.iter().filter(|(k, _)| def.virtual_value(k).is_none()).all(|(k, v)| ini_set(&cand, k, v).is_ok())
        && options.is_none_or(|o| crate::util::write_atomic(&ocand, o.as_bytes(), 0o600).is_ok());
    if !written {
        let _ = fs::remove_file(&cand);
        let _ = fs::remove_file(&ocand);
        return Err(fail("写入 settings.ini 失败", "500 Internal Server Error"));
    }
    let mut args = vec![std::ffi::OsStr::new("check-settings"), cand.as_os_str()];
    if options.is_some() {
        args.push(ocand.as_os_str());
    }
    let o = run_service(c.p, &args[..], true, Limit::Apply);
    let _ = fs::remove_file(&cand);
    let _ = fs::remove_file(&ocand);
    let o = in_time(o, "配置检查", Limit::Apply)?;
    let last = tail_lines(o.stdout.trim_end(), 1);
    match last.split_once(' ') {
        Some(("OK", _)) => Ok(()),
        Some(("ERROR", m)) => Err(bad(m)),
        _ => Err(bad(&format!("配置检查失败：{}", why(&o, &c.tok, 3)))),
    }
}

// ------------------------------------------------------------------ apps
fn apps(p: &Paths) -> String {
    let sp = p.run.join("syspkgs");
    let stale = !nonempty(&sp) || mtime(&p.pkg_list).unwrap_or(0) > mtime(&sp).unwrap_or(0);
    if stale {
        // `pm` starts a JVM (about a second); its answer is cached until packages.list changes
        {
            let o = pm(&["list", "packages", "-s"]);
            let s: String =
                o.lines().map(|l| l.trim_end_matches('\r').trim_start_matches("package:").to_string() + "\n").collect();
            if !s.trim().is_empty() {
                let _ = crate::util::write_atomic(&sp, s.as_bytes(), 0o644);
            }
        }
    }
    let sys: std::collections::HashSet<String> =
        cat(&sp).lines().map(|l| l.split_whitespace().next().unwrap_or("").to_string()).collect();
    let list_read = read_text(&p.pkg_list);
    let list_ok = list_read.is_some();
    let list = list_read.unwrap_or_default();
    // Android users besides the main one (work profile, app clones): the per-user selection
    // (`user:package` entries) needs to know which of them have each app
    let mut others: Vec<u32> = fs::read_dir(&p.user_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .filter(|u| *u != 0)
        .collect();
    others.sort_unstable();
    let mut items = Vec::new();
    let mut known = std::collections::HashSet::new();
    for l in list.lines() {
        let mut f = l.split_whitespace();
        let (Some(pk), Some(uid)) = (f.next(), f.next()) else { continue };
        known.insert(pk.to_string());
        if !pk.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
            || !uid.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        // other users that have it (`us`, only when there are any)
        let us: Vec<String> =
            others.iter().filter(|u| crate::apps::installed(p, &u.to_string(), pk)).map(|u| u.to_string()).collect();
        let us = if us.is_empty() { String::new() } else { format!(",\"us\":[{}]", us.join(",")) };
        items.push(format!(
            "{{\"p\":\"{pk}\",\"u\":{},\"s\":{}{us}}}",
            uid.trim_start_matches('0').parse::<u64>().unwrap_or(0),
            sys.contains(pk) as u8
        ));
    }
    if list_ok {
        icon_housekeeping(p, &known);
    }
    format!("{{\"apps\":[{}]}}", items.join(","))
}

/// `pm ARGS` (starts a JVM, about a second) with a time limit; its stdout
fn pm(args: &[&str]) -> String {
    let mut c = std::process::Command::new("pm");
    c.args(args);
    crate::util::run_limited(c, None, Limit::Quick.dur()).stdout
}

// ------------------------------------------------------------------ icon slots
/// At most `max` icon jobs (APK reads, downloads) at once, one per key. A request whose key is
/// already being worked on, or that finds every slot taken, is answered at once (busy) instead of
/// holding an HTTP thread and connection slot in a queue (API-2: one global lock queued every
/// group icon download, 20 s each, and ~30 of them filled MAX_CONN so status / apply got 503).
struct Slots {
    max: usize,
    busy: std::sync::Mutex<Vec<String>>,
}

struct Slot(&'static Slots, String);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut b = self.0.busy.lock().unwrap_or_else(|e| e.into_inner());
        b.retain(|k| k != &self.1);
    }
}

impl Slots {
    const fn new(max: usize) -> Slots {
        Slots { max, busy: std::sync::Mutex::new(Vec::new()) }
    }
    fn take(&'static self, key: &str) -> Option<Slot> {
        let mut b = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        if b.len() >= self.max || b.iter().any(|k| k == key) {
            return None;
        }
        b.push(key.to_string());
        Some(Slot(self, key.to_string()))
    }
}

/// downloads of proxy-group icons (network bound, each at most Limit::Icon)
static GROUP_ICONS: Slots = Slots::new(4);
/// APK icon reads (CPU and memory: resources.arsc is read whole, up to apk::ARSC_MAX = 16 MiB)
static APP_ICONS: Slots = Slots::new(2);

/// 404 "busy" with Retry-After: the panel asks again a little later (groupicon.tsx, access.tsx);
/// nothing about the icon is remembered
fn icon_busy() -> Response {
    let mut r = fail("busy", "404 Not Found");
    r.headers.push(("Retry-After", "2".into()));
    r
}

// ------------------------------------------------------------------ app icons
/// drop icons of uninstalled apps, anything older than 7 days, keep the folder under 8 MB; at
/// most every 6 hours
fn icon_housekeeping(p: &Paths, known: &std::collections::HashSet<String>) {
    let ic = p.run.join("icons");
    // no package list (packages.list unreadable or empty): nothing can be told to be uninstalled,
    // so nothing is removed (bughunt #12: every icon used to go). NetProxy prunes its icon cache
    // only after every user's app query succeeded (android-platform Main.java:119-124).
    if known.is_empty() || !ic.is_dir() {
        return;
    }
    let stamp = p.run.join("icons.stamp");
    let now = crate::util::now_secs();
    if mtime(&stamp).map(|t| now.saturating_sub(t) < 360 * 60).unwrap_or(false) {
        return;
    }
    let _ = fs::write(&stamp, "");
    let mut files: Vec<(u64, u64, std::path::PathBuf)> = Vec::new();
    for e in fs::read_dir(&ic).into_iter().flatten().flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let mt = mtime(&path).unwrap_or(0);
        // write_atomic's temporary file (pkg.tmp.concordd, pkg.png.tmp.concordd): an icon being
        // written right now; removing it made that rename fail (bughunt #12). One left behind by
        // a write that died goes after an hour (NetProxy also removes its *.png.*.tmp leftovers,
        // Main.java:123, but only once its own writers are done).
        if name.ends_with(".tmp.concordd") {
            if now.saturating_sub(mt) > 3600 {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        let pkg = name.strip_suffix(".none").unwrap_or(&name);
        let pkg = pkg.strip_suffix(".png").unwrap_or(pkg);
        if !known.contains(pkg) || now.saturating_sub(mt) > 7 * 86400 {
            let _ = fs::remove_file(&path);
            continue;
        }
        files.push((mt, fs::metadata(&path).map(|m| m.len()).unwrap_or(0), path));
    }
    files.sort();
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    for (_, sz, path) in files {
        if total <= 8 * 1024 * 1024 {
            break;
        }
        let _ = fs::remove_file(&path);
        total -= sz;
    }
}

/// `?a=appicon&p=PACKAGE`: the app's launcher icon read from its APK (apk.rs), for managers
/// whose WebUI cannot give it (`ksu://icon/<package>` is tried first by the panel, access.tsx).
/// Cached in run/icons/<package>.png (or .png.none holding the APK's mtime when it has none, or 0
/// for an unknown package) until packages.list or the APK changes; the cache is looked at first,
/// and the APK lookup and read run in one of two slots (busy: 404 + Retry-After).
fn appicon(c: &Ctx) -> R {
    let pkg = c.q("p");
    if pkg.is_empty()
        || pkg.len() > 255
        || !pkg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        || pkg.starts_with('.')
    {
        return Err(bad("bad package"));
    }
    let ic = c.p.run.join("icons");
    let _ = fs::create_dir_all(&ic);
    let f = ic.join(format!("{pkg}.png"));
    let none = ic.join(format!("{pkg}.png.none"));
    // the cache first, on files alone (no `pm`, no /data/app walk): bughunt #11, apk_path used to
    // run before it for every request, outside the slots. NetProxy serves a cached icon by its key
    // and never looks a package up per request (httpapi/apps.go:100-114).
    if !app_icon_fresh(c.p, &pkg, &f, &none) {
        match APP_ICONS.take(&pkg) {
            // apk_path (up to two `pm` runs) and the APK read, both within the slot
            Some(_slot) => {
                if !app_icon_fresh(c.p, &pkg, &f, &none) {
                    refresh_app_icon(apk_path(c.p, &pkg).as_deref(), &f, &none);
                }
            }
            // the icon from before the app's update is still better than none
            None if nonempty(&f) => {}
            None => return Err(icon_busy()),
        }
    }
    let data = if nonempty(&f) { fs::read(&f).unwrap_or_default() } else { Vec::new() };
    // r13 http-review #6: bitmaps only. An APK's icon starting with `<svg` used to be served as
    // image/svg+xml from this origin without groupicon's CSP sandbox, so a crafted app could
    // have its script run as the panel if the icon was ever opened by itself. NetProxy serves
    // app icons as image/png only (httpapi/apps.go:133), from a PNG cache its Android side writes.
    let Some(ct) = bitmap_type(&data) else { return Err(fail("no icon", "404 Not Found")) };
    let mut r = out("200 OK", ct, data);
    r.headers.retain(|h| !(h.0 == "Cache-Control" && h.1 == "no-store"));
    r.headers.push(("Cache-Control", "private, max-age=86400".into()));
    Ok(r)
}

/// The cached answer for `pkg` holds: written after packages.list last changed (an install,
/// update or removal rewrites it; NetProxy keys its icons by version and update time, Main.java:160)
/// and, when the APK is in the last `pm list packages -f` (run/pkgapks, read only), not older
/// than it. An unknown package's `.none` holds the same way: its negative answer is not looked
/// up again until packages.list changes (bughunt #11).
fn app_icon_fresh(p: &Paths, pkg: &str, f: &Path, none: &Path) -> bool {
    let list = mtime(&p.pkg_list).unwrap_or(0);
    let am = listed_apk(&cat(&p.run.join("pkgapks")), pkg).and_then(|a| mtime(&a));
    if nonempty(f) {
        let m = mtime(f).unwrap_or(0);
        return m > list && am.is_none_or(|am| m >= am);
    }
    none.exists() && mtime(none).unwrap_or(0) > list && am.is_none_or(|am| cat(none).trim() == am.to_string())
}

/// Within an APP_ICONS slot: the icon read from `apk` into `f`, or `none` (holding the APK's
/// mtime, 0 for a package with no APK) when it has none. An answer that still matches the APK is
/// only stamped fresh, not read again.
fn refresh_app_icon(apk: Option<&Path>, f: &Path, none: &Path) {
    let am = apk.and_then(mtime).unwrap_or(0);
    if nonempty(f) && mtime(f).unwrap_or(0) >= am {
        touch(f);
        return;
    }
    if none.exists() && cat(none).trim() == am.to_string() {
        touch(none);
        return;
    }
    match apk.and_then(crate::apk::icon) {
        Some(b) => {
            if crate::util::write_atomic(f, &b, 0o644).is_ok() {
                let _ = fs::remove_file(none);
            }
        }
        None => {
            let _ = fs::remove_file(f);
            let _ = crate::util::write_atomic(none, format!("{am}\n").as_bytes(), 0o644);
        }
    }
}

fn touch(f: &Path) {
    let _ = fs::OpenOptions::new().write(true).open(f).and_then(|h| h.set_modified(std::time::SystemTime::now()));
}

/// `pkg`'s APK in a run/pkgapks text ("package path" lines)
fn listed_apk(text: &str, pkg: &str) -> Option<std::path::PathBuf> {
    text.lines().find_map(|l| l.split_once(' ').filter(|(k, _)| *k == pkg).map(|(_, v)| std::path::PathBuf::from(v)))
}

/// APK of an installed package: `pm list packages -f` once (cached in run/pkgapks until
/// packages.list changes), `pm path` for one that is not in the list, /data/app last
fn apk_path(p: &Paths, pkg: &str) -> Option<std::path::PathBuf> {
    let cache = p.run.join("pkgapks");
    let find = |t: &str| listed_apk(t, pkg);
    let stale = || !cache.exists() || mtime(&p.pkg_list).unwrap_or(0) > mtime(&cache).unwrap_or(0);
    let mut text = cat(&cache);
    if stale() || find(&text).is_none() && crate::util::now_secs().saturating_sub(mtime(&cache).unwrap_or(0)) > 60 {
        // one `pm` (a JVM, about a second) at a time; whoever waited reads what it wrote
        static PM_LIST: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = PM_LIST.lock().unwrap_or_else(|e| e.into_inner());
        text = cat(&cache);
        if stale() || find(&text).is_none() && crate::util::now_secs().saturating_sub(mtime(&cache).unwrap_or(0)) > 60 {
            let o = pm(&["list", "packages", "-f"]);
            let mut s = String::new();
            for l in o.lines() {
                let l = l.trim_end_matches('\r').trim_start_matches("package:");
                if let Some((path, name)) = l.rsplit_once('=') {
                    if path.ends_with(".apk") && !name.is_empty() && !name.contains(' ') {
                        s.push_str(&format!("{name} {path}\n"));
                    }
                }
            }
            if !s.is_empty() {
                text = s;
            }
            // (also when pm gave nothing: remember the attempt, no busy retries)
            let _ = crate::util::write_atomic(&cache, text.as_bytes(), 0o644);
        }
    }
    if let Some(a) = find(&text).filter(|a| a.is_file()) {
        return Some(a);
    }
    let o = pm(&["path", pkg]);
    if let Some(a) =
        o.lines().find_map(|l| l.trim_end_matches('\r').strip_prefix("package:")).map(std::path::PathBuf::from)
    {
        if a.is_file() {
            return Some(a);
        }
    }
    // /data/app/<pkg>-*/base.apk, /data/app/~~*/<pkg>-*/base.apk
    let app = Path::new("/data/app");
    let pre = format!("{pkg}-");
    for e in fs::read_dir(app).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with(&pre) {
            let b = e.path().join("base.apk");
            if b.is_file() {
                return Some(b);
            }
        } else if n.starts_with("~~") {
            for e2 in fs::read_dir(e.path()).into_iter().flatten().flatten() {
                if e2.file_name().to_string_lossy().starts_with(&pre) {
                    let b = e2.path().join("base.apk");
                    if b.is_file() {
                        return Some(b);
                    }
                }
            }
        }
    }
    None
}

// ------------------------------------------------------------------ proxy-group icons
/// `icon:` of a proxy group (an http(s) address, usually GitHub raw / jsDelivr): fetched once by
/// `fetch::icon` with short time limits (through the core when it runs, then direct), kept in
/// run/groupicons, served from this origin so the panel needs no outside access. A failure is
/// remembered for an hour; the panel shows the group's first letter meanwhile. Downloads run in
/// parallel (at most four, one per address); busy: 404 + Retry-After at once.
fn groupicon(c: &Ctx) -> R {
    let u = c.q("u");
    if !(u.starts_with("https://") || u.starts_with("http://"))
        || u.len() > 2048
        || u.bytes().any(|b| b <= b' ' || b == b'"' || b == b'\'' || b == b'\\' || b == 0x7f)
    {
        return Err(bad("bad url"));
    }
    let dir = c.p.run.join("groupicons");
    let _ = fs::create_dir_all(&dir);
    let key = format!("{:016x}", fnv64(u.as_bytes()));
    let f = dir.join(format!("{key}.img"));
    let none = dir.join(format!("{key}.none"));
    let now = crate::util::now_secs();
    if !nonempty(&f) && !(none.exists() && now.saturating_sub(mtime(&none).unwrap_or(0)) < 3600) {
        // one download per address, at most GROUP_ICONS.max at once; a request that finds its
        // address being fetched or every slot busy is answered at once (API-2)
        let Some(_slot) = GROUP_ICONS.take(&key) else { return Err(icon_busy()) };
        // (one that finished just before this request took the slot)
        if !nonempty(&f) {
            let tmp = dir.join(format!("{key}.tmp"));
            let ok = crate::fetch::icon(c.p, &u, &tmp, std::time::Instant::now() + Limit::Icon.dur()).is_ok();
            let data = fs::read(&tmp).unwrap_or_default();
            let _ = fs::remove_file(&tmp);
            if ok && image_type(&data).is_some() {
                // whole or not at all: a reader never sees half a picture
                if crate::util::write_atomic(&f, &data, 0o644).is_ok() {
                    let _ = fs::remove_file(&none);
                }
            } else {
                let _ = fs::write(&none, "");
            }
        }
    }
    let data = fs::read(&f).unwrap_or_default();
    let Some(ct) = image_type(&data) else { return Err(fail("no icon", "404 Not Found")) };
    let mut r = out("200 OK", ct, data);
    // an SVG opened by itself must not run anything on this origin
    r.headers.push(("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox".into()));
    r.headers.push(("Cache-Control", "private, max-age=86400".into()));
    r.headers.retain(|h| !(h.0 == "Cache-Control" && h.1 == "no-store"));
    Ok(r)
}

/// Content type of an image by its first bytes (the formats the panel shows)
pub(crate) fn image_type(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG") {
        Some("image/png")
    } else if b.len() >= 12 && b.starts_with(b"RIFF") && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else if b.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF8") {
        Some("image/gif")
    } else if b.starts_with(b"\0\0\x01\0") {
        Some("image/x-icon")
    } else {
        let head = String::from_utf8_lossy(&b[..b.len().min(512)]).to_ascii_lowercase();
        head.contains("<svg").then_some("image/svg+xml")
    }
}

/// [`image_type`] of a bitmap (PNG / WebP / JPEG / GIF / ICO), never SVG: what an app icon may
/// be (appicon, apk::icon; r13 http-review #6)
pub(crate) fn bitmap_type(b: &[u8]) -> Option<&'static str> {
    image_type(b).filter(|t| *t != "image/svg+xml")
}

fn fnv64(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x0100_0000_01b3))
}

// ------------------------------------------------------------------ revisions / logs / resources
pub fn revisions_json(p: &Paths) -> String {
    let revd = p.dir.join("revisions");
    let gen = fs::read(p.run.join("profile.gen.yaml")).ok();
    let same = |f: &Path| gen.is_some() && fs::read(f).ok() == gen;
    let mut rc = cat(&p.run.join("rev.cur"));
    if !(nonempty(&revd.join(format!("{rc}.yaml"))) && same(&revd.join(format!("{rc}.yaml")))) {
        rc.clear();
    }
    let mut ts: Vec<u64> = fs::read_dir(&revd)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".yaml")).and_then(|n| n.parse().ok()))
        .collect();
    ts.sort_unstable_by(|a, b| b.cmp(a));
    let mut items = Vec::new();
    for t in ts {
        let meta = read_text(&revd.join(format!("{t}.meta"))).unwrap_or_default();
        let how = kv_get(&meta, "how").unwrap_or_default();
        let pn = kv_get(&meta, "profile").unwrap_or_default();
        let f = revd.join(format!("{t}.yaml"));
        let size = fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
        let cur = if !rc.is_empty() {
            rc == t.to_string()
        } else if same(&f) {
            rc = t.to_string();
            true
        } else {
            false
        };
        items.push(format!(
            "{{\"ts\":{t},\"how\":{},\"profile\":{},\"size\":{size},\"current\":{cur}}}",
            json_str(&how),
            json_str(&pn)
        ));
    }
    format!("[{}]", items.join(","))
}

fn revisions(c: &Ctx) -> R {
    if c.req.method == "POST" {
        let _g = lock!(c);
        let ts = digits(&c.q("ts"));
        if ts.is_empty() {
            return Err(bad("ts?"));
        }
        let o = in_time(run_service(c.p, &["rollback", &ts], true, Limit::Apply), "回滚", Limit::Apply)?;
        return script_result(&o, "回滚失败", &c.tok);
    }
    Ok(json("200 OK", revisions_json(c.p)))
}

/// "OK message" / "ERROR message" last line of a script -> ok / 500
fn script_result(o: &Out, dflt: &str, tok: &str) -> R {
    let r = tail_lines(o.stdout.trim_end(), 1);
    let (st, m) = match r.split_once(' ') {
        Some((a, b)) => (a, b.to_string()),
        None => (r.as_str(), String::new()),
    };
    if st == "OK" {
        return Ok(ok(&format!("\"message\":{}", json_str(&m))));
    }
    // REJECTED: the core refused it (rollback); its reason is the message like an ERROR's
    if matches!(st, "ERROR" | "REJECTED") && !m.is_empty() {
        // the script's own reason; its stderr (curl's message and the like) as detail
        let d = if o.stderr.trim().is_empty() { String::new() } else { why(o, tok, 2) };
        return Err(fail_d(&m, &d, "500 Internal Server Error"));
    }
    // no "OK/ERROR ..." line: the script died early (syntax error, missing tool, killed)
    Err(fail_d(dflt, &why(o, tok, 3), "500 Internal Server Error"))
}

/// `kitecn::update_now` in-process (was geo_update: the Geo databases are no longer refreshed,
/// NetProxy refreshes its rule sets); downloads that run past CONCORDD_LIMIT_DOWNLOAD are killed and
/// the answer is the same 504 as for a script that timed out
fn kitecn_update(c: &Ctx) -> R {
    c.post_only()?;
    // BUG-8: the download runs without the state lock (the list is written atomically); only the
    // reload takes it. 问题 4: one download at a time is kitecn::update's own (a flock shared with
    // the updater and the terminal): BUSY -> 409 at once.
    let l = Limit::Download;
    let t0 = std::time::Instant::now();
    let r = crate::kitecn::update(c.p, t0 + l.dur());
    // 问题 2: a written list leaves its reload owed (run/kite-cn-reload.pending) until a holder of
    // the state lock did it: here when the lock comes within LOCK_WAIT, else the updater (woken
    // now) or the next press, which reloads even when the list did not change again (NetProxy
    // worker/update.go:46-87: the subscription stays persisted with runtime_sync_pending and the
    // next sync applies it)
    crate::updater::wake();
    // r13 ⑨: the answer says whether the core has the list (`reloaded`) and whether its reload is
    // still owed (`pending`); the panel picks its toast from them
    let r = match r {
        Ok(changed) if changed || crate::kitecn::reload_pending(c.p) => {
            match STATE_LOCK.take(c.p, LOCK_WAIT) {
                // the list is written and its reload owed (the updater was woken): not a conflict,
                // the download succeeded (NetProxy worker/update.go:64-68: persisted, pending)
                None => Ok(kitecn_answer("kite-cn 网段已下载，核心正忙，稍后自动重新加载", None, true)),
                Some(_g) => {
                    let rl = crate::kitecn::apply_pending(c.p);
                    let reloaded = !matches!(rl, crate::kitecn::Reload::Failed);
                    let m = crate::kitecn::updated(c.p, rl);
                    Ok(kitecn_answer(&m, Some(reloaded), crate::kitecn::reload_pending(c.p)))
                }
            }
        }
        Ok(_) => Ok(kitecn_answer(&crate::kitecn::unchanged(), None, false)),
        Err(e) if e == crate::kitecn::BUSY => return Err(fail(&e, "409 Conflict")),
        Err(e) => Err(e),
    };
    match r {
        Ok(body) => Ok(ok(&body)),
        Err(_) if t0.elapsed() >= l.dur() => {
            crate::util::log(c.p, "concordd", &format!("kite-cn update timed out after {} s, killed", l.secs()));
            Err(timeout("更新 kite-cn 网段", l))
        }
        Err(e) => Err(fail(&redact(&e, &c.tok), "500 Internal Server Error")),
    }
}

/// r13 ⑨: the fields of a kitecn_update answer: `reloaded` when a reload was run for this list
/// (true: the core has it, or was not running and reads it at its start; false: the reload failed
/// and the core still runs the old list), absent when none was run (the list did not change, or
/// the state lock stayed busy); `pending` (run/kite-cn-reload.pending is still there: the updater,
/// woken, or the next press reloads it). NetProxy keeps a persisted
/// subscription whose runtime sync did not happen as `runtime_synced:false` /
/// `runtime_sync_pending:true` (worker/update.go:46-87, 119-132) and reports both; here the
/// download itself succeeded, so the answer stays 200 with both fields (decision:
/// docs/open-questions.md "r13 接口修复")
fn kitecn_answer(message: &str, reloaded: Option<bool>, pending: bool) -> String {
    let r = reloaded.map(|b| format!(",\"reloaded\":{b}")).unwrap_or_default();
    format!("\"message\":{}{r},\"pending\":{pending}", json_str(message))
}

fn update(c: &Ctx) -> R {
    // the core has no update of its own (NetProxy has none): only the module's check and upgrade
    match c.q("op").as_str() {
        // no state lock: a check changes nothing; it is bounded (update.rs)
        "check" | "" => Ok(json("200 OK", crate::update::check(c.p))),
        // N-1 / API-7: a background job (update.rs job_start), no state lock held here (the
        // installer's customize.sh stops the service with the lock it takes itself, and
        // `concordd install` restarts this backend): 202 at once, then op=progress until it ends
        "module" => {
            c.post_only()?;
            match crate::update::job_start(c.p) {
                Ok(()) => Ok(json("202 Accepted", "{\"ok\":true,\"state\":\"running\"}".into())),
                Err(e) => Err(fail(&e, "409 Conflict")),
            }
        }
        // the job's step and result (run/upgrade.json, kept across the backend's restart)
        "progress" => Ok(json("200 OK", crate::update::job_status(c.p))),
        _ => Err(bad("bad op")),
    }
}

fn logs(c: &Ctx) -> R {
    let f = match c.q("f").as_str() {
        "core" => c.p.run.join("concord.log"),
        "web" => c.p.run.join("web.log"),
        _ => c.p.svc.clone(),
    };
    let n = digits(&c.q("n"));
    let n: usize = if n.is_empty() { 300 } else { n.parse::<usize>().unwrap_or(2000).min(2000) };
    let t = read_text(&f).unwrap_or_default();
    let mut s = redact(&tail_lines(&t, n), &c.tok);
    while s.ends_with('\n') {
        s.pop();
    }
    Ok(text(s))
}

fn resources(p: &Paths) -> String {
    let mut items = Vec::new();
    for f in ["Country.mmdb", "GeoSite.dat", "GeoIP.dat", "geoip.metadb", "GeoLite2-ASN.mmdb", "ASN.mmdb"] {
        let path = p.run.join(f);
        if let Ok(m) = fs::metadata(&path) {
            items.push(format!("{{\"name\":\"{f}\",\"size\":{},\"mtime\":{}}}", m.len(), mtime(&path).unwrap_or(0)));
        }
    }
    format!("[{}]", items.join(","))
}

fn diag(c: &Ctx) -> R {
    c.post_only()?;
    // a report is a read: no state lock, so a slow probe never blocks start / stop / save; one
    // report at a time
    static DIAG: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_g) = DIAG.try_lock() else { return Err(fail("诊断正在进行，请稍后再试", "409 Conflict")) };
    let _ = fs::remove_file(&c.p.diag_file);
    let o = run_service(c.p, &["diag"], false, Limit::Diag);
    if o.timed_out {
        return Err(timeout("诊断", Limit::Diag));
    }
    let t = read_text(&c.p.diag_file).unwrap_or_else(|| o.stdout.clone());
    let mut s = redact(&t, &c.tok);
    while s.ends_with('\n') {
        s.pop();
    }
    Ok(text(s))
}

/// a=ebpf_diag (GET): the core's eBPF preflight for the current settings, run by concordd
/// (`concord tools ebpf status --json`, docs/ebpf-config.md §11); `scope` = configured (default) /
/// all / local / shared; `raw=1` answers the report itself (snake_case fields as the core writes
/// them) instead of the readable text.
fn ebpf_diag(c: &Ctx) -> R {
    static DIAG: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_g) = DIAG.try_lock() else {
        return Err(fail("eBPF 诊断正在进行，请稍后再试", "409 Conflict"));
    };
    let scope = qs(&c.req.query, "scope");
    let raw = qs(&c.req.query, "raw") == "1";
    ebpf_diag_answer(crate::ebpfdiag::run(c.p, &c.ini, &scope, raw))
}

/// ebpf_diag's response for ProbeEBPF's answer
fn ebpf_diag_answer(answer: Result<crate::ebpfdiag::ProbeData, crate::ebpfdiag::DiagError>) -> R {
    use crate::ebpfdiag::{DiagError, ProbeData};
    // host/ebpf.go ProbeEBPF's data (:47-52); `text` (the readable report) and `report` (the
    // core's report as it wrote it) stay for the panel
    let data = |d: &ProbeData| {
        let mut f = format!(
            "\"mode\":{},\"raw\":{},\"content\":{},\"report\":{}",
            json_str(&d.mode),
            d.raw,
            json_str(&d.content),
            d.report_json.trim()
        );
        if !d.raw {
            f.push_str(&format!(",\"text\":{}", json_str(&d.content)));
        }
        f
    };
    match answer {
        Ok(d) => Ok(ok(&data(&d))),
        // NetProxy httpapi/response.go:42-43: ebpf.status_invalid and ebpf.unsupported are 422,
        // with the message and data (host/ebpf.go:37-41, :54), the content the panel shows
        Err(e @ DiagError::Invalid { .. }) => {
            let DiagError::Invalid { raw, content, .. } = &e else { unreachable!() };
            Err(json(
                "422 Unprocessable Entity",
                format!(
                    "{{\"ok\":false,\"code\":{},\"error\":{},\"raw\":{raw},\"content\":{}}}",
                    json_str(e.code()),
                    json_str(e.message()),
                    json_str(content)
                ),
            ))
        }
        Err(e @ DiagError::Unsupported(_)) => {
            let DiagError::Unsupported(d) = &e else { unreachable!() };
            Err(json(
                "422 Unprocessable Entity",
                format!(
                    "{{\"ok\":false,\"code\":{},\"error\":{},{}}}",
                    json_str(e.code()),
                    json_str(e.message()),
                    data(d)
                ),
            ))
        }
        // response.go:34-35: api.timeout is 504
        Err(e @ DiagError::Aborted(_)) => Err(json(
            "504 Gateway Timeout",
            format!("{{\"ok\":false,\"code\":{},\"error\":{}}}", json_str(e.code()), json_str(e.message())),
        )),
        // ebpf.status_failed is not in response.go's list: 500 (:46-50)
        Err(e) => Err(json(
            "500 Internal Server Error",
            format!("{{\"ok\":false,\"code\":{},\"error\":{}}}", json_str(e.code()), json_str(e.message())),
        )),
    }
}

/// a=mode: GET the default / actual / core mode; POST `mode=rule|global|direct` saves the default
/// mode (run/mode.json) and brings the core to the actual mode (mode.rs). As NetProxy
/// `internal/host/mode.go::ApplyMode`: the saved default mode is kept when the runtime switch
/// fails (no rollback), and the answer says it was saved but not applied.
/// r13 ⑦: the settings a=mode switches with, read under the state lock (not the request's
/// [`Ctx::ini`], read before the lock wait)
fn mode_ini(p: &Paths) -> Ini {
    Ini::load(&p.dir.join("settings.ini"))
}

fn mode(c: &Ctx) -> R {
    use crate::mode::{self as m, State};
    let p = c.p;
    let body_mode = || {
        let q = qs(&c.req.query, "mode");
        if q.is_empty() {
            qs(c.body_text().trim(), "mode")
        } else {
            q
        }
    };
    let view = |st: &State, ini: &Ini| {
        let prof = m::profile_mode(&p.run);
        format!(
            "\"defaultMode\":{},\"actualMode\":{},\"available\":[\"rule\",\"global\",\"direct\"]",
            json_str(&m::default_mode_for(st, &prof)),
            json_str(&m::actual_for(st, ini, &prof))
        )
    };
    if c.req.method != "POST" {
        let st = State::load(&p.run);
        let core = if c.running() { m::core_mode(p, &c.ini).unwrap_or_default() } else { String::new() };
        return Ok(ok(&format!("{},\"coreMode\":{}", view(&st, &c.ini), json_str(&core))));
    }
    let want = m::norm(&body_mode());
    if want.is_empty() {
        return Err(bad("mode 只能是 rule、global 或 direct"));
    }
    let _g = lock!(c);
    // r13 ⑦: settings.ini as it is now that the lock is held (c.ini was read before the wait, and a
    // settings write or the Wi-Fi policy may have changed it meanwhile). NetProxy host/mode.go:25-31:
    // ApplyMode takes lockManagedConfig first and reads the config it switches only then
    let ini = mode_ini(p);
    let mut st = State::load(&p.run);
    if st.saved != want {
        st.saved = want.clone();
        st.save(&p.run);
    }
    crate::util::log(p, "mode", &format!("默认模式已保存为 {want}"));
    let apply = || -> Result<(), String> {
        let last = c.apply_json();
        // the same success the Wi-Fi policy takes (wifipolicy.rs evaluate): OK or SAVED
        if last.contains("\"state\":\"OK\"") || last.contains("\"state\":\"SAVED\"") {
            Ok(())
        } else {
            Err(last)
        }
    };
    let st = State::load(&p.run);
    match m::switch(p, &ini, &apply) {
        Ok(sw) => {
            let how = match sw {
                m::Switched::Saved => "saved",
                m::Switched::Patched(_) => "patched",
                m::Switched::Reloaded(_) => "reloaded",
            };
            Ok(ok(&format!(
                "{},\"persisted\":true,\"runtimeSynced\":{},\"how\":\"{how}\"",
                view(&st, &ini),
                how != "saved"
            )))
        }
        Err(e) => Ok(json(
            "500 Internal Server Error",
            format!(
                "{{\"ok\":false,\"error\":{},\"detail\":{},{},\"persisted\":true,\"runtimeSynced\":false}}",
                json_str("默认模式已保存，但运行时同步失败"),
                json_str(&redact(&e, &c.tok)),
                view(&st, &ini)
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(st: &str, timed_out: bool, phase: &str) -> Applied {
        Applied { state: st.into(), message: "m".into(), timed_out, phase: phase.into() }
    }

    #[test]
    fn icon_slots_one_per_key_and_capped() {
        static S: Slots = Slots::new(2);
        let a = S.take("a").expect("free slot");
        // the same address while it is being fetched: busy at once, no second download
        assert!(S.take("a").is_none());
        let b = S.take("b").expect("second slot");
        // every slot taken: busy at once (no queue holding HTTP connections, API-2)
        assert!(S.take("c").is_none());
        drop(a);
        let c = S.take("c").expect("slot given back");
        drop((b, c));
        assert!(S.take("a").is_some());
        let r = icon_busy();
        assert_eq!(r.status, "404 Not Found");
        assert!(r.headers.iter().any(|h| h.0 == "Retry-After"));
    }

    #[test]
    fn head_on_the_api_refused_before_any_action() {
        let d = std::env::temp_dir().join(format!("concordd-head-{}", std::process::id()));
        let _ = fs::create_dir_all(d.join("run"));
        let p = Paths { dir: d.clone(), run: d.join("run"), token: d.join("token"), ..Paths::from_env() };
        fs::write(&p.token, "t0ken\n").unwrap();
        let tok = token(&p);
        assert_eq!(tok, "t0ken");
        let req = |m: &str, path: &str, t: &str| Request {
            method: m.into(),
            path: path.into(),
            query: "a=update&op=check".into(),
            headers: vec![("Host".into(), "127.0.0.1:9091".into()), ("X-Token".into(), t.into())],
            body: Vec::new(),
        };
        // API-10: HEAD with the token: 405 from the gate (http.rs) and from handle, nothing run
        let r = gate(&p, &req("HEAD", "/cgi-bin/api", &tok)).expect("refused");
        assert_eq!(r.status, "405 Method Not Allowed");
        assert_eq!(handle(&p, &req("HEAD", "/cgi-bin/api", &tok)).status, "405 Method Not Allowed");
        // r12 A4: any other method than GET / POST with the token: 405 Allow: GET, POST from the
        // gate and from handle, nothing run (they used to run as a GET)
        for m in ["PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "get"] {
            let r = gate(&p, &req(m, "/cgi-bin/api", &tok)).expect("refused");
            assert_eq!(r.status, "405 Method Not Allowed", "{m}");
            assert!(r.headers.iter().any(|h| h.0 == "Allow" && h.1 == "GET, POST"), "{m}");
            assert_eq!(handle(&p, &req(m, "/cgi-bin/api", &tok)).status, "405 Method Not Allowed", "{m}");
            // without the token: 401 first, as for HEAD
            assert_eq!(gate(&p, &req(m, "/cgi-bin/api", "wrong")).expect("refused").status, "401 Unauthorized");
        }
        // GET with the token passes the gate; static files need no token
        assert!(gate(&p, &req("GET", "/cgi-bin/api", &tok)).is_none());
        assert!(gate(&p, &req("GET", "/index.html", "")).is_none());
        // r12: HEAD on a static file passes the gate like GET (NetProxy httpapi/server.go:316-318),
        // with or without a token; only the API refuses it
        assert!(gate(&p, &req("HEAD", "/index.html", "")).is_none());
        assert!(gate(&p, &req("HEAD", "/", &tok)).is_none());
        // HEAD on the API without the token: 401 first, as NetProxy checks the secret before HEAD
        // (server.go:320-329)
        assert_eq!(gate(&p, &req("HEAD", "/cgi-bin/api", "wrong")).expect("refused").status, "401 Unauthorized");
        // no Host: refused before the token is even looked at
        let mut r = req("POST", "/cgi-bin/api", &tok);
        r.headers.retain(|h| h.0 != "Host");
        assert_eq!(gate(&p, &r).expect("refused").status, "403 Forbidden");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn wrong_token_answer_is_held_back_not_slept_in_the_slot() {
        // bughunt2 #8: the gate no longer sleeps 1 s on a wrong token inside the connection slot;
        // it returns the 401 at once with a 1 s delay that http.rs waits out after the slot is
        // given back
        let d = std::env::temp_dir().join(format!("concordd-badtok-{}", std::process::id()));
        let _ = fs::create_dir_all(d.join("run"));
        let p = Paths { dir: d.clone(), run: d.join("run"), token: d.join("token"), ..Paths::from_env() };
        fs::write(&p.token, "t0ken\n").unwrap();
        let req = |t: &str| hreq("GET", "/cgi-bin/api", &[("Host", "127.0.0.1:9091"), ("X-Token", t)]);
        let t0 = std::time::Instant::now();
        let r = gate(&p, &req("wrong")).expect("refused");
        assert!(t0.elapsed() < Duration::from_millis(500), "{:?}", t0.elapsed());
        assert_eq!(r.status, "401 Unauthorized");
        assert_eq!(r.delay, WRONG_TOKEN_DELAY);
        // the right token: no answer, nothing held
        assert!(gate(&p, &req("t0ken")).is_none());
        // other refusals are not held back
        let r = gate(&p, &hreq("GET", "/cgi-bin/api", &[("X-Token", "t0ken")])).expect("refused");
        assert_eq!((r.status, r.delay), ("403 Forbidden", Duration::ZERO));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn right_token_passes_with_the_held_answers_full() {
        // r13 http-review #1: with MAX_HELD wrong-token answers waiting, the right token still
        // passes (the gate and api()'s second check alike); only a wrong one gets 503 at once.
        // NetProxy: a wrong secret is answered at once (httpapi/server.go:320-324).
        assert!(check_token("t0ken", "t0ken", true).is_ok());
        assert!(check_token("t0ken", "t0ken", false).is_ok());
        let r = check_token("t0ken", "wrong", true).unwrap_err();
        assert_eq!((r.status, r.delay), ("503 Service Unavailable", Duration::ZERO));
        assert!(r.headers.iter().any(|h| h.0 == "Retry-After" && h.1 == "1"));
        let r = check_token("t0ken", "wrong", false).unwrap_err();
        assert_eq!((r.status, r.delay), ("401 Unauthorized", WRONG_TOKEN_DELAY));
        // no token file: nothing passes, not even an empty X-Token
        assert!(check_token("", "", false).is_err());
    }

    #[test]
    fn host_and_origin_on_the_panel_port() {
        // r13 http-review #8: port 80 is sent without ":80" (NetProxy adds it before comparing,
        // httpapi/server.go:285-287); other ports need theirs
        assert!(host_ok("127.0.0.1:9091", 9091) && host_ok("localhost:9091", 9091));
        assert!(!host_ok("127.0.0.1", 9091) && !host_ok("127.0.0.1:9092", 9091) && !host_ok("", 9091));
        assert!(host_ok("127.0.0.1", 80) && host_ok("localhost", 80) && host_ok("127.0.0.1:80", 80));
        assert!(!host_ok("evil.example", 80) && !host_ok("127.0.0.1:8080", 80));
        assert!(origin_ok("http://127.0.0.1", 80) && origin_ok("http://localhost:80", 80));
        assert!(origin_ok("http://127.0.0.1:9091", 9091) && !origin_ok("https://127.0.0.1:9091", 9091));
        assert!(!origin_ok("http://127.0.0.1", 9091));
        // WEB_PORT out of range: the default, in the listener and the check alike (web::port_of)
        let d = std::env::temp_dir().join(format!("concordd-r13-port-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("run")).unwrap();
        fs::write(d.join("token"), "t0ken\n").unwrap();
        let p = Paths { dir: d.clone(), run: d.join("run"), token: d.join("token"), ..Paths::from_env() };
        for (v, port) in [("70000", 9091), ("0", 9091), ("x", 9091), ("80", 80), ("8080", 8080)] {
            fs::write(d.join("settings.ini"), format!("WEB_PORT={v}\n")).unwrap();
            assert_eq!(crate::web::port(&p), port, "{v}");
            let ok = hreq("GET", "/cgi-bin/api", &[("Host", &format!("127.0.0.1:{port}")), ("X-Token", "t0ken")]);
            assert!(gate(&p, &ok).is_none(), "{v}");
        }
        // on port 80 a Host without the port passes the gate
        fs::write(d.join("settings.ini"), "WEB_PORT=80\n").unwrap();
        let r =
            hreq("GET", "/cgi-bin/api", &[("Host", "127.0.0.1"), ("Origin", "http://127.0.0.1"), ("X-Token", "t0ken")]);
        assert!(gate(&p, &r).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn app_icons_are_bitmaps_only() {
        // r13 http-review #6: an SVG is no app icon (NetProxy serves image/png only,
        // httpapi/apps.go:133); group icons keep SVG behind their CSP sandbox
        assert_eq!(bitmap_type(b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>"), None);
        assert_eq!(bitmap_type(b"\x89PNG\r\n\x1a\n"), Some("image/png"));
        assert_eq!(image_type(b"<svg xmlns="), Some("image/svg+xml"));
    }

    fn hreq(m: &str, path: &str, h: &[(&str, &str)]) -> Request {
        Request {
            method: m.into(),
            path: path.into(),
            query: String::new(),
            headers: h.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn static_files_get_only_refused_on_the_headers() {
        // bughunt #1: a POST to a static path with a 16 MiB Content-Length is refused by the gate
        // (http.rs runs it before any body byte is read), not read whole and then answered 405
        let p = Paths::from_env();
        let big = crate::http::MAX_BODY.to_string();
        for m in ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
            let r = gate(&p, &hreq(m, "/index.html", &[("Content-Length", &big)])).expect("refused");
            assert_eq!(r.status, "405 Method Not Allowed", "{m}");
            assert!(r.headers.iter().any(|h| h.0 == "Allow" && h.1 == "GET, HEAD"), "{m}");
            assert_eq!(handle(&p, &hreq(m, "/index.html", &[])).status, "405 Method Not Allowed", "{m}");
        }
        // r12: HEAD is a GET without the body (NetProxy httpapi/server.go:316-318, panel.go:56
        // http.ServeContent): it passes, and with a body it is refused like a GET with one
        assert!(gate(&p, &hreq("HEAD", "/index.html", &[])).is_none());
        let h = |hd: &[(&str, &str)]| gate(&p, &hreq("HEAD", "/app.js", hd)).map(|r| r.status);
        assert_eq!(h(&[("Content-Length", "5")]), Some("413 Payload Too Large"));
        assert_eq!(h(&[("Transfer-Encoding", "chunked")]), Some("411 Length Required"));
        assert_eq!(h(&[("Content-Length", "0")]), None);
        // a GET with a body: 413 on the headers; chunked 411; a bad length 400
        let st = |h: &[(&str, &str)]| gate(&p, &hreq("GET", "/app.js", h)).map(|r| r.status);
        assert_eq!(st(&[("Content-Length", "5")]), Some("413 Payload Too Large"));
        assert_eq!(st(&[("Content-Length", &big)]), Some("413 Payload Too Large"));
        assert_eq!(st(&[("Transfer-Encoding", "chunked")]), Some("411 Length Required"));
        assert_eq!(st(&[("Content-Length", "x")]), Some("400 Bad Request"));
        // a plain GET (or an explicit zero length) is served, no token needed
        assert_eq!(st(&[]), None);
        assert_eq!(st(&[("Content-Length", "0")]), None);
    }

    fn icon_dir(tag: &str) -> (std::path::PathBuf, Paths) {
        let d = std::env::temp_dir().join(format!("concordd-icons-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("run/icons")).unwrap();
        let p = Paths { dir: d.clone(), run: d.join("run"), pkg_list: d.join("packages.list"), ..Paths::from_env() };
        (d, p)
    }

    fn set_age(f: &Path, secs_ago: u64) {
        let t = std::time::SystemTime::now() - Duration::from_secs(secs_ago);
        fs::OpenOptions::new().write(true).open(f).unwrap().set_modified(t).unwrap();
    }

    #[test]
    fn app_icon_cache_before_any_lookup() {
        // bughunt #11: a cached icon is served on files alone: apk_path (pm list -f, pm path,
        // the /data/app walk) is not run, so run/pkgapks is never written
        let (d, p) = icon_dir("cache");
        fs::write(&p.pkg_list, "com.a 10100 0 /data/user/0/com.a default:targetSdkVersion=34 3003\n").unwrap();
        set_age(&p.pkg_list, 600);
        let png = b"\x89PNG\r\n\x1a\nrest".to_vec();
        let f = p.run.join("icons/com.a.png");
        fs::write(&f, &png).unwrap();
        let rq = Request { query: "a=appicon&p=com.a".into(), ..hreq("GET", "/cgi-bin/api", &[]) };
        let c = Ctx { p: &p, req: &rq, ini: Ini::load(&d.join("settings.ini")), tok: String::new(), id: String::new() };
        let r = appicon(&c).ok().expect("served");
        assert_eq!((r.status, r.body), ("200 OK", png.clone()));
        assert!(!p.run.join("pkgapks").exists(), "apk_path ran before the cache");
        // packages.list changed after the icon was cached (an update): looked up again
        let none = p.run.join("icons/com.a.png.none");
        set_age(&f, 1200);
        assert!(!app_icon_fresh(&p, "com.a", &f, &none));
        // the APK as last listed (pkgapks, read only) newer than the icon: looked up again
        set_age(&f, 0);
        assert!(app_icon_fresh(&p, "com.a", &f, &none));
        let apk = d.join("base.apk");
        fs::write(&apk, "x").unwrap();
        fs::write(p.run.join("pkgapks"), format!("com.a {}\n", apk.display())).unwrap();
        set_age(&f, 300);
        assert!(!app_icon_fresh(&p, "com.a", &f, &none));
        // packages.list rewritten but the APK older than the icon: only stamped fresh in the
        // slot, not read again (the bytes stay, no .none)
        set_age(&apk, 900);
        set_age(&f, 800);
        assert!(!app_icon_fresh(&p, "com.a", &f, &none));
        refresh_app_icon(Some(&apk), &f, &none);
        assert!(app_icon_fresh(&p, "com.a", &f, &none));
        assert_eq!(fs::read(&f).unwrap(), png);
        assert!(!none.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_package_negative_cached() {
        // bughunt #11: a package with no APK gets a .none ("0") and is not looked up again (no pm
        // per request) until packages.list changes
        let (d, p) = icon_dir("neg");
        fs::write(&p.pkg_list, "com.a 10100 0 x\n").unwrap();
        set_age(&p.pkg_list, 600);
        let f = p.run.join("icons/no.such.png");
        let none = p.run.join("icons/no.such.png.none");
        assert!(!app_icon_fresh(&p, "no.such", &f, &none));
        refresh_app_icon(None, &f, &none);
        assert_eq!(fs::read_to_string(&none).unwrap().trim(), "0");
        assert!(!f.exists());
        assert!(app_icon_fresh(&p, "no.such", &f, &none));
        let rq = Request { query: "a=appicon&p=no.such".into(), ..hreq("GET", "/cgi-bin/api", &[]) };
        let c = Ctx { p: &p, req: &rq, ini: Ini::load(&d.join("settings.ini")), tok: String::new(), id: String::new() };
        assert_eq!(appicon(&c).err().expect("no icon").status, "404 Not Found");
        assert!(!p.run.join("pkgapks").exists(), "looked up despite the negative cache");
        // an install since: asked again
        set_age(&none, 1200);
        assert!(!app_icon_fresh(&p, "no.such", &f, &none));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn icon_housekeeping_keeps_writes_and_needs_a_list() {
        // bughunt #12
        let (d, p) = icon_dir("hk");
        let ic = p.run.join("icons");
        for n in ["com.a.png", "com.b.png", "com.b.png.none", "com.a.tmp.concordd", "com.c.png.tmp.concordd"] {
            fs::write(ic.join(n), "x").unwrap();
        }
        set_age(&ic.join("com.c.png.tmp.concordd"), 2 * 3600);
        // no package list: nothing removed, and the 6-hour stamp not spent
        icon_housekeeping(&p, &std::collections::HashSet::new());
        assert_eq!(fs::read_dir(&ic).unwrap().count(), 5);
        assert!(!p.run.join("icons.stamp").exists());
        // with a list: the uninstalled app's files go, a write in progress stays, an old leftover goes
        let known: std::collections::HashSet<String> = ["com.a".to_string()].into_iter().collect();
        icon_housekeeping(&p, &known);
        let mut left: Vec<String> =
            fs::read_dir(&ic).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, ["com.a.png", "com.a.tmp.concordd"]);
        // apps() with packages.list unreadable: no housekeeping at all
        let _ = fs::remove_file(p.run.join("icons.stamp"));
        let _ = apps(&Paths { pkg_list: d.join("missing.list"), user_dir: d.join("users"), ..p.clone() });
        assert!(!p.run.join("icons.stamp").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn settings_apply_kept_only_ok_saved() {
        // BUG-1 (NetProxy host/config.go:325-326: any apply error rolls back)
        assert!(applied("OK", false, "committed").kept());
        assert!(applied("SAVED", false, "saved").kept());
        assert!(!applied("REJECTED", false, "untouched").kept());
        assert!(!applied("ERROR", false, "").kept());
        assert!(!applied("", false, "").kept());
        assert_eq!(applied("OK", false, "").json(), "\"apply\":{\"state\":\"OK\",\"message\":\"m\"}");
    }

    #[test]
    fn runtime_fix_by_phase_and_core_state() {
        use RuntimeFix::*;
        // kept: nothing to undo
        assert_eq!(runtime_fix(true, false, "committed", true, true), None);
        // N-3: timed out after the core took it (phase read, not guessed): the new settings stay
        assert_eq!(runtime_fix(false, true, "committed", true, true), None);
        assert_eq!(runtime_fix(false, true, "saved", false, false), None);
        // N-3: timed out while generating: the core was never touched
        assert_eq!(runtime_fix(false, true, "prepared", true, true), Some(Unchanged));
        // N-3: timed out after the PUT, core still up: state unknown, the old settings applied again
        assert_eq!(runtime_fix(false, true, "reload", true, true), Some(Reapply));
        // N-3: timed out half way through a restart: the core is down, started on the old settings
        assert_eq!(runtime_fix(false, true, "affected", true, false), Some(Start));
        // N-2: refused, or put back with its listeners running: nothing to do for the core
        assert_eq!(runtime_fix(false, false, "untouched", true, true), Some(Unchanged));
        // N-2: put-back not taken: the old settings applied again
        assert_eq!(runtime_fix(false, false, "affected", true, true), Some(Reapply));
        // N-2: stopped after the put-back failed its listeners too / restart failed: started again
        assert_eq!(runtime_fix(false, false, "affected", true, false), Some(Start));
        // not running before: the files only (NetProxy journal.WasRunning)
        assert_eq!(runtime_fix(false, false, "affected", false, false), Some(Unchanged));
        assert_eq!(runtime_fix(false, true, "reload", false, true), Some(Unchanged));
    }

    #[test]
    fn no_time_left_is_unknown_not_reapply() {
        use RuntimeFix::*;
        // fix14 #5: PUT unanswered, no time left to restart (phase unknown): the files only, no
        // second full `service apply` under the lock
        assert_eq!(runtime_fix(false, false, "unknown", true, true), Some(Unknown));
        assert_eq!(runtime_fix(false, true, "unknown", true, true), Some(Unknown));
        // the core is gone meanwhile: started on the restored settings as before
        assert_eq!(runtime_fix(false, false, "unknown", true, false), Some(Start));
        // not running before: the files only
        assert_eq!(runtime_fix(false, false, "unknown", false, true), Some(Unchanged));
        // still a reload left at "reload" (cut off after the PUT) is re-applied
        assert_eq!(runtime_fix(false, true, "reload", true, true), Some(Reapply));
        let u = unknown_undo("应用失败，已恢复原设置（本次修改未保存）");
        assert_eq!(u.runtime, "unknown");
        assert!(u.message.contains("核心当前状态未知"));
        assert!(u.json().starts_with("\"restored\":true,\"runtime\":\"unknown\",\"runtime_error\":"));
    }

    #[test]
    fn forced_kill_is_never_started_again() {
        use RuntimeFix::*;
        // R1 (r12): phase cleanup_failed (the core had to be killed) wins over every other case:
        // the core is down now and was running before, which alone would have been Start
        assert_eq!(runtime_fix(false, false, "cleanup_failed", true, false), Some(Forced));
        assert_eq!(runtime_fix(false, true, "cleanup_failed", true, false), Some(Forced));
        assert_eq!(runtime_fix(false, false, "cleanup_failed", true, true), Some(Forced));
        // the same core state without the kill is still started again
        assert_eq!(runtime_fix(false, false, "affected", true, false), Some(Start));
        let u = forced_undo("应用失败，已恢复原设置（本次修改未保存）");
        assert_eq!(u.runtime, "failed");
        assert!(u.message.contains("自动恢复运行已暂停") && u.message.contains("请重启设备后重试"));
        assert!(u.json().starts_with("\"restored\":true,\"runtime\":\"failed\",\"runtime_error\":"));
    }

    // M1 (r12 §271): a failed recovery start that had to kill the core is a forced kill in the
    // transaction (NetProxy config_transaction.go:390-394 markCleanupFailed); any other failure,
    // or a success, is not
    #[test]
    fn recovery_start_killed_is_forced() {
        let killed = crate::supervisor::forced_message(true);
        assert!(start_recovery_forced(1, &killed));
        assert!(start_recovery_forced(2, &format!("启动失败：端口被占用；{killed}")));
        // the start failed but its clean-up stopped the core normally
        assert!(!start_recovery_forced(1, "启动失败：核心未就绪"));
        assert!(!start_recovery_forced(1, ""));
        // refused because of an earlier kill in this boot: already marked, not a new kill
        assert!(!start_recovery_forced(1, crate::supervisor::CLEANUP_PAUSED));
        // exit 0 never marks
        assert!(!start_recovery_forced(0, &killed));
    }

    // B2 / A1 / A3 (r12): the panel waits at least the daemon's worst case for each action that
    // takes the state lock and runs scripts under their limits (panel/src/api.ts timeoutFor,
    // BACKEND_WORST_SECS). The panel used to give up first: mode 165 s < 170 s, profile_add 300 s <
    // 350 s, profile_update 300 / 420 s < 350 / 470 s, kitecn_update 210 s < 350 s, script with a
    // url 270 s < 440 s, core op=stop 75 s < 80 s
    #[test]
    fn panel_waits_at_least_the_daemons_worst_case() {
        let ts = include_str!("../../../panel/src/api.ts");
        let num = |name: &str| -> u64 {
            let pre = format!("export const {name} = ");
            let l = ts.lines().find_map(|l| l.strip_prefix(pre.as_str())).unwrap_or_else(|| panic!("{name} missing"));
            l.trim_end_matches(';').trim().parse().unwrap_or_else(|_| panic!("{name}: {l}"))
        };
        // the panel's copies are the daemon's limits
        let consts = [
            ("LOCK_WAIT_SECS", LOCK_WAIT.as_secs()),
            ("APPLY_LIMIT_SECS", Limit::Apply.secs()),
            ("RECOVER_LIMIT_SECS", Limit::Recover.secs()),
            ("DOWNLOAD_LIMIT_SECS", Limit::Download.secs()),
            ("UPDATE_ALL_LIMIT_SECS", Limit::UpdateAll.secs()),
            ("START_LIMIT_SECS", Limit::Start.secs()),
            ("STOP_LIMIT_SECS", Limit::Stop.secs()),
            ("QUICK_LIMIT_SECS", Limit::Quick.secs()),
        ];
        for (n, v) in consts {
            assert_eq!(num(n), v, "{n}");
        }
        let margin = num("WAIT_MARGIN_SECS");
        assert!(margin > 0);
        // BACKEND_WORST_SECS.<action>: `A + 2 * B + C`, evaluated from the panel's own constants
        let block = ts.split("export const BACKEND_WORST_SECS = {").nth(1).expect("BACKEND_WORST_SECS");
        let block = block.split("} as const;").next().unwrap();
        let eval = |action: &str| -> u64 {
            let pre = format!("  {action}: ");
            let e =
                block.lines().find_map(|l| l.strip_prefix(pre.as_str())).unwrap_or_else(|| panic!("{action} missing"));
            e.trim_end_matches(',')
                .split('+')
                .map(|t| {
                    let t = t.trim();
                    match t.split_once('*') {
                        Some((k, n)) => k.trim().parse::<u64>().unwrap() * num(n.trim()),
                        None => num(t),
                    }
                })
                .sum()
        };
        // the daemon's worst case: the state lock, then each step at its limit
        let daemon = |steps: &[Limit]| LOCK_WAIT.as_secs() + steps.iter().map(|l| l.secs()).sum::<u64>();
        use Limit::*;
        for (action, worst) in [
            ("mode", daemon(&[Apply])),
            // r13 #1 / #3: the download (before the lock now), the apply, the transaction's
            // recovery when the apply did not keep the change
            ("profile_add", daemon(&[Download, Apply, Recover])),
            ("profile_update", daemon(&[Download, Apply, Recover])),
            ("profile_update_all", daemon(&[UpdateAll, Apply, Recover])),
            // kitecn.rs update_now: the download, then its reload under Limit::Apply
            ("kitecn_update", daemon(&[Download, Apply])),
            // profile.rs put-script fetches the url (Limit::Download), then post_then_apply
            ("script_url", daemon(&[Download, Apply, Recover])),
            ("settings", daemon(&[Apply, Apply, Recover])),
            ("profile_edit", daemon(&[Apply, Recover])),
            // A2-5 (r14): a new URL is downloaded (before the lock), then written and applied
            ("profile_set", daemon(&[Download, Apply, Recover])),
            ("core_stop", daemon(&[Stop, Quick])),
            ("core_start", daemon(&[Start, Quick])),
        ] {
            let panel = eval(action) + margin;
            assert!(panel >= worst, "{action}: panel waits {panel} s < daemon {worst} s");
            assert!(ts.contains(&format!("s(BACKEND_WORST_SECS.{action})")), "{action}: timeoutFor uses it");
        }
        assert!(ts.contains("const s = (sec: number) => (sec + WAIT_MARGIN_SECS) * 1000;"));
        // r13 ②: the busy marker's guard (store.ts run / runOr) never fires before the request's
        // own abort: its default covers every action's request plus a read and the run margin,
        // and runLimitFor adds the margin to the action's own timeoutFor
        let store = include_str!("../../../panel/src/store.ts");
        let run_limit: u64 = store
            .lines()
            .find_map(|l| l.strip_prefix("export const RUN_LIMIT_SECS = "))
            .expect("RUN_LIMIT_SECS")
            .trim_end_matches(';')
            .parse()
            .expect("RUN_LIMIT_SECS literal");
        assert!(store.contains("export const RUN_LIMIT_MS = RUN_LIMIT_SECS * 1000;"));
        assert!(!store.contains("6 * 60 * 1000"), "the fixed 360 s guard is gone");
        let (run_margin, read) = (num("RUN_MARGIN_SECS"), num("READ_LIMIT_SECS"));
        assert!(run_margin > 0);
        for action in [
            "mode",
            "profile_add",
            "profile_update",
            "profile_update_all",
            "kitecn_update",
            "script_url",
            "settings",
            "profile_edit",
            "profile_set",
            "core_stop",
            "core_start",
        ] {
            let need = eval(action) + margin + read + run_margin;
            assert!(run_limit >= need, "{action}: run guard {run_limit} s < request {need} s");
        }
        assert!(ts.contains("return timeoutFor(a, q, post) + (reads * READ_LIMIT_SECS + RUN_MARGIN_SECS) * 1000;"));
        // r13 ⑫: a=appicon has its own limit, about 45 s, at least its two `pm` runs (Limit::Quick)
        let icon = ts
            .lines()
            .find_map(|l| l.strip_prefix("export const APPICON_LIMIT_SECS = "))
            .expect("APPICON_LIMIT_SECS")
            .trim_end_matches(';');
        assert_eq!(icon, "2 * QUICK_LIMIT_SECS + 15");
        let icon = 2 * num("QUICK_LIMIT_SECS") + 15;
        assert!(icon >= 2 * Limit::Quick.secs() + 10 && icon <= 60, "appicon {icon} s");
        assert!(ts.contains("return APPICON_LIMIT_SECS * 1000;"));
    }

    // A2-4 (r14): a script save the generator could not run is an ERROR apply (put back)
    #[test]
    fn script_not_run_is_a_failed_save() {
        let mut a = applied("OK", false, "committed");
        a.message = "已热重载；覆写脚本未执行（ReferenceError: x is not defined），配置照常应用".into();
        script_not_run_is_failure(&mut a);
        assert_eq!((a.state.as_str(), a.phase.as_str()), ("ERROR", "affected"));
        assert_eq!(a.message, "覆写脚本执行失败：ReferenceError: x is not defined");
        assert_eq!(runtime_fix(a.kept(), false, &a.phase, true, true), Some(RuntimeFix::Reapply));
        let mut s = applied("SAVED", false, "saved");
        s.message = "核心未运行，启动时生效；覆写脚本未执行（boom），配置照常应用".into();
        script_not_run_is_failure(&mut s);
        assert_eq!(
            (s.state.as_str(), s.phase.as_str(), s.message.as_str()),
            ("ERROR", "saved", "覆写脚本执行失败：boom")
        );
        let mut k = applied("OK", false, "committed");
        k.message = "已热重载".into();
        script_not_run_is_failure(&mut k);
        assert_eq!(k.state, "OK");
        let mut r = applied("REJECTED", false, "untouched");
        r.message = "x；覆写脚本未执行（boom），配置照常应用".into();
        script_not_run_is_failure(&mut r);
        assert_eq!(r.state, "REJECTED");
    }

    // r13 ⑤: an undone settings / options apply is an error answer (NetProxy host/config.go:325-326
    // → config_transaction.go:337-359, httpapi/response.go:44-48: 500), with what was undone
    #[test]
    fn undone_apply_is_an_error_answer() {
        let a = applied("REJECTED", false, "affected");
        let u = Undo {
            message: "应用失败，已恢复原设置（本次修改未保存）".into(),
            runtime: "failed",
            runtime_error: "x".into(),
        };
        let r = undone_answer(Some(""), &u, &a);
        assert_eq!(r.status, "500 Internal Server Error");
        let b = String::from_utf8(r.body.clone()).unwrap();
        assert!(b.starts_with("{\"ok\":false,\"error\":\"应用失败，已恢复原设置（本次修改未保存）\""), "{b}");
        for part in [
            "\"detail\":\"REJECTED m\"",
            "\"changed\":\"\"",
            "\"restored\":true",
            "\"runtime\":\"failed\"",
            "\"runtime_error\":\"x\"",
            "\"apply\":{\"state\":\"REJECTED\"",
        ] {
            assert!(b.contains(part), "{part}: {b}");
        }
        // a=options has no `changed`
        let b = String::from_utf8(undone_answer(None, &u, &a).body).unwrap();
        assert!(!b.contains("changed"), "{b}");
    }

    // r13 ⑨: kitecn_update says whether a reload ran and took (reloaded) and whether it is still
    // owed (pending); NetProxy worker/update.go:46-87, 119-132 (runtime_synced / runtime_sync_pending)
    #[test]
    fn kitecn_answer_says_reload_and_pending() {
        assert_eq!(kitecn_answer("m", Some(true), false), "\"message\":\"m\",\"reloaded\":true,\"pending\":false");
        assert_eq!(kitecn_answer("m", Some(false), true), "\"message\":\"m\",\"reloaded\":false,\"pending\":true");
        // busy lock / unchanged list: no reload ran
        assert_eq!(kitecn_answer("m", None, true), "\"message\":\"m\",\"pending\":true");
        assert_eq!(kitecn_answer("m", None, false), "\"message\":\"m\",\"pending\":false");
    }

    // r13 ⑦: a=mode reads settings.ini again once it holds the lock (NetProxy host/mode.go:25-31)
    #[test]
    fn mode_reads_settings_under_the_lock() {
        let d = std::env::temp_dir().join(format!("concordd-mode-ini-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let p = Paths { dir: d.clone(), run: d.join("run"), ..Paths::from_env() };
        fs::write(d.join("settings.ini"), "WIFI_POLICY_ENABLED=\"0\"\n").unwrap();
        let before = mode_ini(&p);
        assert_eq!(before.raw("WIFI_POLICY_ENABLED"), Some("0"));
        // changed while the request waited for the lock: the switch sees the new value
        fs::write(d.join("settings.ini"), "WIFI_POLICY_ENABLED=\"1\"\n").unwrap();
        assert_eq!(mode_ini(&p).raw("WIFI_POLICY_ENABLED"), Some("1"));
        let _ = fs::remove_dir_all(&d);
    }

    // A2 (r12): every a=options switch on its own (IPV6=11 / SNIFFER=10 / a repeated key are refused)
    #[test]
    fn options_switches_are_single_bits() {
        for ok in ["", "0", "1"] {
            assert!(options_bool(ok), "{ok:?}");
        }
        for bad in ["11", "10", "2", "01", "1\n1", " 1", "true"] {
            assert!(!options_bool(bad), "{bad:?}");
        }
    }

    #[test]
    fn recovery_timeout_is_said_with_its_limit() {
        // R1-3 (r12): NetProxy's rollback budget (config_transaction.go:339), said in the answer
        assert_eq!(Limit::Recover.secs(), 90);
        assert_eq!(recover_timeout("启动"), "启动超时（90 秒），已终止，未再次启动核心");
        assert!(recover_timeout("重新应用原设置").contains("未再次启动核心"));
    }

    #[test]
    fn snapshot_only_not_found_is_no_file() {
        // N-4: NetProxy config_transaction.go:169-176 (os.IsNotExist only)
        let d = std::env::temp_dir().join(format!("concordd-n4-{}", std::process::id()));
        let _ = fs::create_dir_all(d.join("dir"));
        fs::write(d.join("f"), b"A=1\n").unwrap();
        assert_eq!(snapshot(&d.join("f")).unwrap(), Some(b"A=1\n".to_vec()));
        assert_eq!(snapshot(&d.join("missing")).unwrap(), None);
        // a read error that is not NotFound (here EISDIR) is an error, not "no file": the write
        // is refused and nothing would be deleted on restore
        assert!(snapshot(&d.join("dir")).is_err());
        assert!(d.join("dir").is_dir());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn undo_answer_keys() {
        // N-5: the panel reads restored (files put back) and runtime (the core) apart
        let u = Undo { message: "x".into(), runtime: "failed", runtime_error: "e".into() };
        assert_eq!(u.json(), "\"restored\":true,\"runtime\":\"failed\",\"runtime_error\":\"e\"");
        let u = Undo { message: "x".into(), runtime: "unchanged", runtime_error: String::new() };
        assert_eq!(u.json(), "\"restored\":true,\"runtime\":\"unchanged\"");
    }

    #[test]
    fn settings_restore_puts_snapshot_back() {
        // BUG-1: NetProxy host/config_transaction.go:383 transaction.restore()
        let d = std::env::temp_dir().join(format!("concordd-bug1-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let sp = d.join("settings.ini");
        let old = b"EBPF_LOCAL_DATA_PLANE=\"socket_assign\"\nSUB_UA=\"x\"\n".to_vec();
        fs::write(&sp, &old).unwrap();
        ini_set(&sp, "EBPF_LOCAL_DATA_PLANE", "cgroup").unwrap();
        assert_ne!(fs::read(&sp).unwrap(), old);
        restore_file(&sp, Some(&old)).unwrap();
        assert_eq!(fs::read(&sp).unwrap(), old);
        // no file before the write: none after the restore
        restore_file(&sp, None).unwrap();
        assert!(!sp.exists());
        restore_file(&sp, None).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn write_failed_puts_every_file_back() {
        // fix14-2 #2 / #6 (NetProxy host/config.go:280-282: a failed write rolls the transaction
        // back): options writes override/options then SUB_DNS, settings key after key; a write
        // that fails half way puts back the ones before it and answers 500 with restored
        let d = std::env::temp_dir().join(format!("concordd-fx2-wf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let (sp, of) = (d.join("settings.ini"), d.join("options"));
        let ini0 = b"SUB_UA=\"a\"\nAUTO_START=\"1\"\n".to_vec();
        fs::write(&sp, &ini0).unwrap();
        // override/options did not exist before the write: it is removed again
        let txn = Txn::of(&[of.as_path(), sp.as_path()], false).unwrap();
        crate::util::write_atomic(&of, b"LOG_LEVEL=debug\n", 0o600).unwrap();
        ini_set(&sp, "SUB_UA", "b").unwrap();
        // the next key cannot be written (its temporary file is taken by a directory)
        let tmp = sp.with_extension("tmp.concordd");
        fs::create_dir_all(&tmp).unwrap();
        let e = ini_set(&sp, "AUTO_START", "0").unwrap_err();
        fs::remove_dir_all(&tmp).unwrap();
        let r = txn.write_failed("settings.ini（AUTO_START）", &e);
        assert_eq!(r.status, "500 Internal Server Error");
        let b = String::from_utf8(r.body).unwrap();
        assert!(b.contains("\"restored\":true"), "{b}");
        assert!(b.contains("写入 settings.ini（AUTO_START） 失败，已恢复原设置"), "{b}");
        assert_eq!(fs::read(&sp).unwrap(), ini0);
        assert!(!of.exists());
        // the put-back itself fails: restored false, and it says why
        let txn = Txn::of(&[sp.as_path()], false).unwrap();
        ini_set(&sp, "SUB_UA", "c").unwrap();
        fs::create_dir_all(&tmp).unwrap();
        let r = txn.write_failed("settings.ini（SUB_UA）", &"x");
        fs::remove_dir_all(&tmp).unwrap();
        let b = String::from_utf8(r.body).unwrap();
        assert!(b.contains("\"restored\":false") && b.contains("且恢复原设置失败"), "{b}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn profile_edit_files_and_undo_answer() {
        // fix14-2 #2: post_then_apply snapshots what each put writes (NetProxy config.go:254-257:
        // the snapshots before any write)
        let d = Path::new("/p/id1");
        assert_eq!(profile_files(d, "put-yaml"), vec![d.join("config.yaml"), d.join("config.bak"), d.join("meta")]);
        assert_eq!(profile_files(d, "put-rules"), vec![d.join("rules")]);
        assert_eq!(profile_files(d, "put-script"), vec![d.join("script.js"), d.join("script_url")]);
        assert!(profile_files(d, "select").is_empty());
        // a rejected apply: the rules file back to what it held
        let t = std::env::temp_dir().join(format!("concordd-fx2-pf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join("rules"), b"DOMAIN,a,DIRECT\n").unwrap();
        let files = profile_files(&t, "put-rules");
        let refs: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
        let txn = Txn::of(&refs, false).unwrap();
        fs::write(t.join("rules"), b"DOMAIN,b,DIRECT\n").unwrap();
        txn.restore_disk().unwrap();
        assert_eq!(fs::read(t.join("rules")).unwrap(), b"DOMAIN,a,DIRECT\n");
        let _ = fs::remove_dir_all(&t);
        // the answer: the apply alone when kept, else message + restored + runtime + apply
        let a = applied("OK", false, "committed");
        assert_eq!(undo_extra(None, &a), a.json());
        let u = Undo { message: "m2".into(), runtime: "unchanged", runtime_error: String::new() };
        let r = applied("REJECTED", false, "untouched");
        assert_eq!(
            undo_extra(Some(u), &r),
            format!("\"message\":\"m2\",\"restored\":true,\"runtime\":\"unchanged\",{}", r.json())
        );
    }

    // r13 #1: a profile directory in the transaction (profile_update / profile_delete /
    // profile_add): put back as it was, what the change added removed, a created directory
    // removed again. NetProxy config_transaction.go:84-150 (snapshots before any write),
    // :461-476 restoreConfigSnapshot (each file back, a new one removed).
    #[test]
    fn profile_dir_snapshot_restored() {
        let t = std::env::temp_dir().join(format!("concordd-r13-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        let d = t.join("pa");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("meta"), b"name=A\nmode=full\n").unwrap();
        fs::write(d.join("config.yaml"), b"proxies: []\n").unwrap();
        fs::write(t.join("current"), b"pa\n").unwrap();
        let cur = t.join("current");
        let mut txn = Txn::of(&[cur.as_path()], false).unwrap().dir(&d).ok().unwrap();
        // the delete of the current profile, and a profile the change created
        fs::remove_dir_all(&d).unwrap();
        fs::write(&cur, b"pb\n").unwrap();
        let nd = t.join("pnew");
        fs::create_dir_all(&nd).unwrap();
        fs::write(nd.join("meta"), b"name=N\n").unwrap();
        txn.created(&nd);
        txn.restore_disk().unwrap();
        assert_eq!(fs::read(d.join("meta")).unwrap(), b"name=A\nmode=full\n");
        assert_eq!(fs::read(d.join("config.yaml")).unwrap(), b"proxies: []\n");
        assert_eq!(fs::read(&cur).unwrap(), b"pa\n");
        assert!(!nd.exists());
        // an update that wrote config.yaml and added script.js: both undone
        let txn = Txn::of(&[], false).unwrap().dir(&d).ok().unwrap();
        fs::write(d.join("config.yaml"), b"proxies: [x]\n").unwrap();
        fs::write(d.join("script.js"), b"x").unwrap();
        txn.restore_disk().unwrap();
        assert_eq!(fs::read(d.join("config.yaml")).unwrap(), b"proxies: []\n");
        assert!(!d.join("script.js").exists());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        // a directory that was not there is no snapshot (and stays away)
        assert!(snapshot_dir(&t.join("none")).unwrap().is_none());
        let _ = fs::remove_dir_all(&t);
    }

    // r13 #1: a profile change whose apply was undone is a failure (500, ok:false) with the undo
    // and the apply; NetProxy host/config.go:325-326 + httpapi/response.go:44-48
    #[test]
    fn undone_profile_change_is_an_error() {
        let u = Undo {
            message: "应用失败，已恢复原设置（本次修改未保存）".into(),
            runtime: "unchanged",
            runtime_error: String::new(),
        };
        let a = applied("REJECTED", false, "untouched");
        let mut a = a;
        a.message = "listeners".into();
        let r = undone(&u, &a);
        assert_eq!(r.status, "500 Internal Server Error");
        let b = String::from_utf8(r.body.clone()).unwrap();
        assert!(b.starts_with("{\"ok\":false,\"error\":\"应用失败，已恢复原设置（本次修改未保存）\",\"detail\":\"REJECTED listeners\","), "{b}");
        assert!(
            b.contains("\"restored\":true,\"runtime\":\"unchanged\"")
                && b.contains("\"apply\":{\"state\":\"REJECTED\""),
            "{b}"
        );
        // r13 #4: one subscription of an update-all in the answer
        assert_eq!(all_result("pa", "A", None), "{\"id\":\"pa\",\"name\":\"A\",\"ok\":true}");
        assert_eq!(
            all_result("pb", "B \"x\"", Some("下载失败")),
            "{\"id\":\"pb\",\"name\":\"B \\\"x\\\"\",\"ok\":false,\"error\":\"下载失败\"}"
        );
    }

    #[test]
    fn image_types() {
        // (was apk.rs image_types) the group icons the panel shows
        assert_eq!(image_type(b"\x89PNG\r\n"), Some("image/png"));
        assert_eq!(image_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_type(b"<?xml version='1.0'?><svg xmlns="), Some("image/svg+xml"));
        assert_eq!(image_type(b"<html>"), None);
    }

    #[test]
    fn script_lines_ok_error_rejected() {
        let o = |out: &str, code: i32| Out { code, stdout: out.into(), stderr: String::new(), timed_out: false };
        let body = |r: R| -> (String, String) {
            let r = match r {
                Ok(r) | Err(r) => r,
            };
            (r.status.to_string(), String::from_utf8_lossy(&r.body).into_owned())
        };
        let (st, b) = body(script_result(&o("OK 已回滚到 12-29 09:00\n", 0), "回滚失败", ""));
        assert!(st.starts_with("200") && b.contains("\"message\":\"已回滚到 12-29 09:00\""), "{b}");
        let (st, b) = body(script_result(&o("REJECTED 核心没有接受这份修订\n", 2), "回滚失败", ""));
        assert!(st.starts_with("500") && b.contains("\"error\":\"核心没有接受这份修订\""), "{b}");
        let (_, b) = body(script_result(&o("", 1), "回滚失败", ""));
        assert!(b.contains("\"error\":\"回滚失败\""), "{b}");
    }

    // Q-H: NetProxy httpapi/response.go:42-43 — ebpf.status_invalid and ebpf.unsupported answer
    // 422 with their data (host/ebpf.go:37-41, :54), the scope error (ebpf.status_failed) 500;
    // a passed preflight is ok with the data and the panel's `text`
    #[test]
    fn ebpf_diag_answers() {
        use crate::ebpfdiag::tests::{go_report, stub_core};
        let call = |p: &Paths, query: &str| -> (String, String) {
            let req =
                Request { method: "GET".into(), path: "/".into(), query: query.into(), headers: vec![], body: vec![] };
            let c = Ctx { p, req: &req, ini: Ini::default(), tok: String::new(), id: String::new() };
            let r = match ebpf_diag(&c) {
                Ok(r) | Err(r) => r,
            };
            (r.status.to_string(), String::from_utf8_lossy(&r.body).into_owned())
        };
        let report = go_report("preflight_passed");
        let p = stub_core(&report, "", 0);
        let (st, b) = call(&p, "a=ebpf_diag");
        assert!(
            st.starts_with("200") && b.starts_with("{\"ok\":true,\"mode\":\"configured\",\"raw\":false,"),
            "{st} {b}"
        );
        assert!(
            b.contains(&format!("\"report\":{report}")) && b.contains("\"text\":\"结论: 可用（eBPF 能力预检通过）"),
            "{b}"
        );
        let (st, b) = call(&p, "a=ebpf_diag&scope=bogus");
        assert!(st.starts_with("500") && b.contains("\"code\":\"ebpf.status_failed\""), "{st} {b}");
        let report = go_report("unsupported");
        let p = stub_core(&report, "x\n", 1);
        let (st, b) = call(&p, "a=ebpf_diag&raw=1");
        assert!(st.starts_with("422"), "{st} {b}");
        assert!(
            b.starts_with("{\"ok\":false,\"code\":\"ebpf.unsupported\",\"error\":\"eBPF 能力检查未通过\",\"mode\":\"configured\",\"raw\":true,\"content\":")
                && !b.contains("\"text\""),
            "{b}"
        );
        assert!(b.contains(&format!("\"content\":{}", json_str(&report))), "{b}");
        // review diag-1/2, host/ebpf.go:53-55: an inconclusive report is 422 ebpf.unsupported, and
        // its text says 无法确认, never 可用
        let report = go_report("inconclusive");
        let p = stub_core(&report, "x\n", 1);
        let (st, b) = call(&p, "a=ebpf_diag");
        assert!(st.starts_with("422") && b.contains("\"code\":\"ebpf.unsupported\""), "{st} {b}");
        assert!(b.contains("\"text\":\"结论: 无法确认：1 项必要检查查不出"), "{b}");
        assert!(!b.contains("结论: 可用"), "{b}");
        // response.go:34-35, contract/result.go:40-41: a run past the time limit is 504 api.timeout
        let r = match ebpf_diag_answer(Err(crate::ebpfdiag::DiagError::Aborted("操作超时".into()))) {
            Ok(r) | Err(r) => r,
        };
        assert_eq!(r.status, "504 Gateway Timeout");
        assert_eq!(String::from_utf8_lossy(&r.body), "{\"ok\":false,\"code\":\"api.timeout\",\"error\":\"操作超时\"}");
        let p = stub_core("not json", "", 0);
        let (st, b) = call(&p, "a=ebpf_diag");
        assert!(st.starts_with("422") && b.contains("\"code\":\"ebpf.status_invalid\""), "{st} {b}");
        assert!(b.contains("\"raw\":false,\"content\":\"无法读取 eBPF 诊断报告"), "{b}");
    }

    #[test]
    fn query_values() {
        assert_eq!(qs("a=status&id=pa", "id"), "pa");
        assert_eq!(qs("ab=1&a=2", "a"), "2");
        assert_eq!(qs("name=%E6%96%B0+x", "name"), "新 x");
        assert_eq!(qs("a=1", "b"), "");
    }
}
