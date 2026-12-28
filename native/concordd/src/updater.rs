//! Subscription and geo database auto-update (replaces updater.sh's 10-minute sleep loop). The
//! thread computes the next due time from the profiles (meta interval / updated / retry_at) and
//! geo.stamp and sleeps until then (timer.rs: CLOCK_BOOTTIME timer, woken early whenever the panel
//! changes a setting or a profile). A failed download keeps the old file and is retried after 30
//! minutes; a busy state lock postpones the run by a minute.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::settings::Ini;
use crate::timer::Waiter;
use crate::util::{
    cat, current_id, digits, kv_get, log, meta_set, now_secs, read_text, redact, run_script, tail_lines, token,
    trim_log, valid_id, Limit, Paths, STATE_LOCK,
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
    Geo,
}

/// What is due and when (unix seconds), from the files the panel and the scripts keep.
pub fn plan(p: &Paths, ini: &Ini, geo_retry: u64, not_before: u64) -> Vec<(u64, Job)> {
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
    if ini.get("GEO_AUTO_UPDATE") == "1" {
        let h = ini.num("GEO_UPDATE_HOURS", 24).clamp(6, 168);
        let last = digits(&cat(&p.run.join("geo.stamp"))).parse::<u64>().unwrap_or(0);
        v.push(((last + h * 3600).max(geo_retry).max(not_before), Job::Geo));
    }
    v.sort_by_key(|x| x.0);
    v
}

fn run_profile(p: &Paths, id: &str) {
    let meta = p.prof.join(id).join("meta");
    let name = kv_get(&read_text(&meta).unwrap_or_default(), "name").unwrap_or_default();
    let r = crate::profile::run(p, &["update", id], b"");
    if let Ok(d) = &r {
        if !d.warn.is_empty() {
            log(p, "updater", &format!("{name}: {}", redact(&d.warn, &token(p))));
        }
    }
    if r.is_ok() {
        meta_set(&meta, "retry_at", "0");
        log(p, "updater", &format!("updated {name}"));
        if current_id(p) == id {
            let a = run_script(p, "concord.sh", &["apply"], None, true, Limit::Apply);
            let last = tail_lines(&a.stdout, 1);
            log(p, "updater", &format!("apply: {}", last.split(' ').next().unwrap_or("")));
        }
    } else {
        meta_set(&meta, "retry_at", &(now_secs() + 1800).to_string());
        let why = tail_lines(&redact(&r.err().unwrap_or_default(), &token(p)), 1);
        log(p, "updater", &format!("update failed for {name}: {why}"));
    }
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
        let mut geo_retry = 0u64;
        let mut busy_until = 0u64;
        // a job that ran is not run again within 30 minutes, whatever its files say (a script
        // that succeeds without moving its due time must not make this a busy loop)
        let mut ran: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        loop {
            for f in [p.svc.clone(), p.run.join("concord.log"), p.run.join("web.log")] {
                trim_log(&f, 524288);
            }
            let ini = Ini::load(&p.dir.join("settings.ini"));
            let mut jobs = plan(&p, &ini, geo_retry, not_before.max(busy_until));
            for (due, job) in jobs.iter_mut() {
                if let Some(t) = ran.get(&format!("{job:?}")) {
                    *due = (*due).max(t + 1800);
                }
            }
            jobs.sort_by_key(|x| x.0);
            ACTIVE.store(ini.get("SUB_AUTO_UPDATE") == "1" || ini.get("GEO_AUTO_UPDATE") == "1", Ordering::SeqCst);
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
            let Some(_g) = STATE_LOCK.take(&p, Duration::ZERO) else {
                log(&p, "updater", "busy, will try later");
                busy_until = now + 60;
                continue;
            };
            busy_until = 0;
            for (_, job) in jobs.iter().filter(|(d, _)| *d <= now) {
                ran.insert(format!("{job:?}"), now);
                match job {
                    Job::Profile(id) => {
                        crate::util::set_caller(&format!("updater:profile {id}"));
                        run_profile(&p, id)
                    }
                    Job::Geo => {
                        crate::util::set_caller("updater:geo");
                        // a failure is in service.log already (geo: failed ...)
                        if crate::geo::update(&p, false, Instant::now() + Limit::Download.dur()).is_err() {
                            geo_retry = now_secs() + 1800;
                        }
                    }
                }
            }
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
        fs::write(t.join("run/geo.stamp"), "5000\n").unwrap();
        std::env::set_var("CONCORD_DIR", &t);
        let p = Paths::from_env();
        let ini = Ini::parse("SUB_AUTO_UPDATE=1\nGEO_AUTO_UPDATE=1\nGEO_UPDATE_HOURS=3\n");
        let v = plan(&p, &ini, 0, 0);
        assert_eq!(
            v,
            vec![
                (5000 + 6 * 3600, Job::Geo),
                (1000 + 24 * 3600, Job::Profile("pa".into())),
                (999999, Job::Profile("pc".into()))
            ]
        );
        let ini = Ini::parse("SUB_AUTO_UPDATE=0\nGEO_AUTO_UPDATE=0\n");
        assert!(plan(&p, &ini, 0, 0).is_empty());
        let _ = fs::remove_dir_all(&t);
    }
}
