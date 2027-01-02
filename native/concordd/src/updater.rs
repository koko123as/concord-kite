//! Subscription and kite-cn auto-update (replaces updater.sh's 10-minute sleep loop). The Geo
//! database update (geo.rs, GEO_AUTO_UPDATE / GEO_UPDATE_HOURS) is gone: NetProxy refreshes only its
//! rule sets (sing-box remote rule sets, here kite-cn), Country.mmdb / GeoSite.dat come with the
//! module. The thread computes the next due time from the profiles (meta interval / updated /
//! retry_at) and kite-cn.stamp and sleeps until then (timer.rs: CLOCK_BOOTTIME timer, woken early
//! whenever the panel changes a setting or a profile). A failed subscription keeps the old file and
//! is retried like NetProxy src/netproxyd/internal/worker/worker.go (workerRetryDelay,
//! classifyWorkerError): a network failure after 1 min doubling up to 1 h, any other after 15 min
//! doubling up to 6 h (meta retry_n counts the attempts); a busy state lock postpones the run by a
//! minute. kite-cn (kitecn.rs) is refreshed daily while a path bypasses it.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::settings::Ini;
use crate::timer::Waiter;
use crate::util::{
    current_id, digits, kv_get, log, meta_set, now_secs, read_text, redact, tail_lines, token, trim_log, valid_id,
    Limit, Paths, STATE_LOCK,
};

static WAITER: OnceLock<Waiter> = OnceLock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// re-plan now (settings or profiles changed)
pub fn wake() {
    if let Some(w) = WAITER.get() {
        w.notify();
    }
}

/// auto update enabled and the thread running (panel status "updater")
pub fn active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, PartialEq)]
pub enum Job {
    Profile(String),
    KiteCn,
    /// 问题 2: a written kite-cn list the core has not reloaded yet (kitecn.rs reload_pending)
    KiteCnReload,
}

/// worker.go workerRetryDelay: base doubled per attempt up to max (transient 1 min .. 1 h,
/// permanent 15 min .. 6 h), in seconds
pub fn retry_delay(attempt: u64, transient: bool) -> u64 {
    let (base, max) = if transient { (60, 3600) } else { (15 * 60, 6 * 3600) };
    let mut d: u64 = base;
    for _ in 1..attempt.max(1) {
        if d >= max {
            break;
        }
        d = if d > max / 2 { max } else { d * 2 };
    }
    d.min(max)
}

/// worker.go classifyWorkerError: timeouts and network failures (connection, DNS, an HTTP request
/// that did not get through) are transient; the rest (a bad subscription, conversion) permanent.
/// concordd's failures are messages (fetch.rs curl_why), so the words decide.
pub fn transient(why: &str) -> bool {
    let w = why.to_ascii_lowercase();
    [
        "超时",
        "timeout",
        "timed out",
        "连接",
        "connection",
        "域名解析",
        "dns",
        "curl 6",
        "curl 7",
        "curl 28",
        "curl 35",
        "curl 52",
        "curl 56",
    ]
    .iter()
    .any(|k| w.contains(k))
}

/// kite-cn is refreshed while a path bypasses it (EBPF_*_BYPASS_CN, settings.def default 1)
fn kitecn_on(ini: &Ini) -> bool {
    let on = |k: &str| match ini.raw(k) {
        Some(v) => v.trim_matches('"') == "1",
        None => crate::settings::def_default(crate::settings::DEF, k).as_deref() == Some("1"),
    };
    on("EBPF_LOCAL_BYPASS_CN") || on("EBPF_SHARED_BYPASS_CN")
}

/// What is due and when (unix seconds), from the files the panel and the scripts keep.
pub fn plan(p: &Paths, ini: &Ini, kitecn_retry: u64, not_before: u64) -> Vec<(u64, Job)> {
    let mut v = Vec::new();
    if ini.get("SUB_AUTO_UPDATE") == "1" {
        let mut dirs: Vec<PathBuf> =
            std::fs::read_dir(&p.prof).into_iter().flatten().flatten().map(|e| e.path()).collect();
        dirs.sort();
        for d in dirs {
            let id = d.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            if !valid_id(&id) || !crate::util::nonempty(&d.join("url")) {
                continue;
            }
            let meta = read_text(&d.join("meta")).unwrap_or_default();
            let n = |k: &str| digits(&kv_get(&meta, k).unwrap_or_default()).parse::<u64>().unwrap_or(0);
            let iv = n("interval");
            if iv == 0 {
                continue;
            }
            let due = (n("updated") + iv * 3600).max(n("retry_at")).max(not_before);
            v.push((due, Job::Profile(id)));
        }
    }
    if kitecn_on(ini) {
        v.push((crate::kitecn::next_due(p).max(kitecn_retry).max(not_before), Job::KiteCn));
    }
    // owed whatever the settings say now (the list was written): at once
    if crate::kitecn::reload_pending(p) {
        v.push((not_before, Job::KiteCnReload));
    }
    v.sort_by_key(|x| x.0);
    v
}

/// How long a finished download waits for the state lock to be written and applied (BUG-8: the
/// downloads run without it, so a panel action never waits for the network; a lock still busy
/// after this postpones the job by a minute and the download is done again then)
const COMMIT_WAIT: Duration = Duration::from_secs(20);

/// One subscription: downloaded without the state lock, written and applied with it. false when
/// the lock stayed busy (nothing written; retried in a minute).
fn run_profile(p: &Paths, id: &str) -> bool {
    let meta = p.prof.join(id).join("meta");
    let name = kv_get(&read_text(&meta).unwrap_or_default(), "name").unwrap_or_default();
    let f = crate::profile::fetch_update(p, id, Instant::now() + Limit::Download.dur());
    let Some(_g) = STATE_LOCK.take(p, COMMIT_WAIT) else {
        log(p, "updater", &format!("{name}: busy, will write the update later"));
        return false;
    };
    // A2-1 (r14): the current profile is written and applied in one transaction (api.rs
    // updater_commit_current): an apply that does not keep the new subscription puts the profile
    // back and is a failed update (retried below), as the panel's update (profile_update_one)
    let current = current_id(p) == id;
    let r = f.and_then(|f| {
        if current {
            crate::api::updater_commit_current(p, id, f)
        } else {
            crate::profile::commit_update(p, id, f)
        }
    });
    if let Ok(w) = &r {
        if !w.is_empty() {
            log(p, "updater", &format!("{name}: {}", redact(w, &token(p))));
        }
    }
    if r.is_ok() {
        meta_set(&meta, "retry_at", "0");
        meta_set(&meta, "retry_n", "0");
        log(p, "updater", &format!("updated {name}{}", if current { " (applied)" } else { "" }));
    } else {
        let why = tail_lines(&redact(&r.err().unwrap_or_default(), &token(p)), 1);
        let m = read_text(&meta).unwrap_or_default();
        let n = digits(&kv_get(&m, "retry_n").unwrap_or_default()).parse::<u64>().unwrap_or(0) + 1;
        let delay = retry_delay(n, transient(&why));
        meta_set(&meta, "retry_n", &n.to_string());
        meta_set(&meta, "retry_at", &(now_secs() + delay).to_string());
        log(p, "updater", &format!("update failed for {name}: {why}（{} 分钟后重试）", delay / 60));
    }
    true
}

/// 问题 2: the owed kite-cn reload under the state lock (NetProxy worker/update.go:46-87
/// applyRuntimeSync after the list was persisted). None when the lock stayed busy: still owed, the
/// KiteCnReload job tries again in a minute.
fn kitecn_reload(p: &Paths) -> Option<crate::kitecn::Reload> {
    let _g = STATE_LOCK.take(p, COMMIT_WAIT)?;
    Some(crate::kitecn::apply_pending(p))
}

pub fn start(p: Arc<Paths>) {
    let Ok(w) = Waiter::new() else {
        log(&p, "updater", "cannot create its timer; auto update is off");
        return;
    };
    let _ = WAITER.set(w);
    // like updater.sh: nothing in the first minute after boot / start
    let grace = std::env::var("CONCORDD_UPDATE_GRACE").ok().and_then(|v| v.parse().ok()).unwrap_or(60u64);
    let not_before = now_secs() + grace;
    std::thread::spawn(move || {
        let w = WAITER.get().expect("set above");
        let mut kitecn_retry = 0u64;
        let mut kitecn_n = 0u64;
        let mut busy_until = 0u64;
        // a job that ran is not run again within 30 minutes, whatever its files say (a script
        // that succeeds without moving its due time must not make this a busy loop)
        let mut ran: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        loop {
            for f in [p.svc.clone(), p.run.join("concord.log"), p.run.join("web.log")] {
                trim_log(&f, 524288);
            }
            let ini = Ini::load(&p.dir.join("settings.ini"));
            let mut jobs = plan(&p, &ini, kitecn_retry, not_before.max(busy_until));
            for (due, job) in jobs.iter_mut() {
                if let Some(t) = ran.get(&format!("{job:?}")) {
                    *due = (*due).max(t + 1800);
                }
            }
            jobs.sort_by_key(|x| x.0);
            ACTIVE.store(ini.get("SUB_AUTO_UPDATE") == "1" || kitecn_on(&ini), Ordering::SeqCst);
            let now = now_secs();
            let Some((next, _)) = jobs.first() else {
                w.wait(None);
                continue;
            };
            if *next > now {
                // sleep until the next one is due (or the panel changes something)
                let _ = w.wait(Some(Duration::from_secs(next - now)));
                continue;
            }
            // BUG-8: no state lock around the downloads; each job takes it only to write and apply
            let mut busy = false;
            for (_, job) in jobs.iter().filter(|(d, _)| *d <= now) {
                match job {
                    Job::Profile(id) => {
                        crate::util::set_caller(&format!("updater:profile {id}"));
                        if run_profile(&p, id) {
                            ran.insert(format!("{job:?}"), now);
                        } else {
                            busy = true;
                        }
                    }
                    Job::KiteCn => {
                        ran.insert(format!("{job:?}"), now);
                        crate::util::set_caller("updater:kite-cn");
                        // a failure is in service.log already (kite-cn: update failed ...); the
                        // list is written atomically, the reload needs the lock
                        match crate::kitecn::update(&p, Instant::now() + Limit::Download.dur()) {
                            Ok(changed) => {
                                kitecn_retry = 0;
                                kitecn_n = 0;
                                // 问题 2: the reload stays owed until done (KiteCnReload)
                                if (changed || crate::kitecn::reload_pending(&p)) && kitecn_reload(&p).is_none() {
                                    log(&p, "updater", "kite-cn: busy, the reload is tried again in a minute");
                                    busy = true;
                                }
                            }
                            // 问题 4: the panel or the terminal is downloading it: not a failure
                            Err(e) if e == crate::kitecn::BUSY => {
                                ran.remove(&format!("{job:?}"));
                                kitecn_retry = now_secs() + 60;
                            }
                            Err(e) => {
                                kitecn_n += 1;
                                kitecn_retry = now_secs() + retry_delay(kitecn_n, transient(&e));
                            }
                        }
                    }
                    Job::KiteCnReload => {
                        crate::util::set_caller("updater:kite-cn");
                        match kitecn_reload(&p) {
                            None => busy = true,
                            // a failed reload stays owed: again in 30 minutes (ran)
                            Some(crate::kitecn::Reload::Failed) => {
                                ran.insert(format!("{job:?}"), now);
                            }
                            Some(_) => {
                                ran.remove(&format!("{job:?}"));
                            }
                        }
                    }
                }
            }
            busy_until = if busy { now_secs() + 60 } else { 0 };
            // a change made from the panel while we ran is planned in the next round (its
            // notify is still pending on the eventfd)
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn plan_from_files() {
        let t = std::env::temp_dir().join(format!("concordd-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        fs::create_dir_all(t.join("profiles/pa")).unwrap();
        fs::create_dir_all(t.join("profiles/pb")).unwrap();
        fs::create_dir_all(t.join("profiles/pc")).unwrap();
        fs::create_dir_all(t.join("run")).unwrap();
        fs::write(t.join("profiles/pa/url"), "https://x\n").unwrap();
        fs::write(t.join("profiles/pa/meta"), "interval=24\nupdated=1000\n").unwrap();
        fs::write(t.join("profiles/pb/url"), "https://y\n").unwrap();
        fs::write(t.join("profiles/pb/meta"), "interval=0\n").unwrap();
        fs::write(t.join("profiles/pc/url"), "https://z\n").unwrap();
        fs::write(t.join("profiles/pc/meta"), "interval=1\nupdated=1000\nretry_at=999999\n").unwrap();
        std::env::set_var("CONCORD_DIR", &t);
        let p = Paths::from_env();
        // GEO_AUTO_UPDATE / GEO_UPDATE_HOURS are retired: a line left over plans nothing
        let ini = Ini::parse("SUB_AUTO_UPDATE=1\nGEO_AUTO_UPDATE=1\nGEO_UPDATE_HOURS=3\nEBPF_LOCAL_BYPASS_CN=0\nEBPF_SHARED_BYPASS_CN=0\n");
        let v = plan(&p, &ini, 0, 0);
        assert_eq!(v, vec![(1000 + 24 * 3600, Job::Profile("pa".into())), (999999, Job::Profile("pc".into()))]);
        let ini = Ini::parse("SUB_AUTO_UPDATE=0\nGEO_AUTO_UPDATE=0\nEBPF_LOCAL_BYPASS_CN=0\nEBPF_SHARED_BYPASS_CN=0\n");
        assert!(plan(&p, &ini, 0, 0).is_empty());
        // kite-cn (default on): due now while run/providers/kite-cn.txt is missing, else a day after
        // kite-cn.stamp
        let ini = Ini::parse("SUB_AUTO_UPDATE=0\nGEO_AUTO_UPDATE=0\n");
        assert_eq!(plan(&p, &ini, 0, 0), vec![(0, Job::KiteCn)]);
        fs::create_dir_all(t.join("run/providers")).unwrap();
        fs::write(t.join("run/providers/kite-cn.txt"), "1.0.1.0/24\n").unwrap();
        fs::write(t.join("run/kite-cn.stamp"), "7000\n").unwrap();
        assert_eq!(plan(&p, &ini, 0, 0), vec![(7000 + 86400, Job::KiteCn)]);
        assert_eq!(plan(&p, &ini, 99999999, 0), vec![(99999999, Job::KiteCn)]);
        // 问题 2: a reload still owed (the panel wrote the list, its lock wait ran out) is planned
        // at once, whatever the kite-cn settings say now
        fs::write(t.join("run/kite-cn-reload.pending"), "x\n").unwrap();
        assert_eq!(plan(&p, &ini, 99999999, 5), vec![(5, Job::KiteCnReload), (99999999, Job::KiteCn)]);
        let off = Ini::parse("SUB_AUTO_UPDATE=0\nEBPF_LOCAL_BYPASS_CN=0\nEBPF_SHARED_BYPASS_CN=0\n");
        assert_eq!(plan(&p, &off, 0, 0), vec![(0, Job::KiteCnReload)]);
        let _ = fs::remove_dir_all(&t);
    }

    #[test]
    fn retry_like_netproxy_worker() {
        // worker.go workerRetryDelay
        assert_eq!(retry_delay(1, true), 60);
        assert_eq!(retry_delay(2, true), 120);
        assert_eq!(retry_delay(7, true), 3600);
        assert_eq!(retry_delay(30, true), 3600);
        assert_eq!(retry_delay(0, false), 900);
        assert_eq!(retry_delay(3, false), 3600);
        assert_eq!(retry_delay(6, false), 6 * 3600);
        assert!(transient("下载失败：sub.example.com：超时（连接 15 秒 / 总共 120 秒）"));
        assert!(transient("sub.example.com：域名解析失败（curl 6）"));
        assert!(!transient("下载失败：sub.example.com：服务器返回错误（curl 22：boom <url>）"));
    }
}
