//! The daemon's view of the core's eBPF data plane (started by `concordd serve`): while the
//! helper rules are up (run/dataplane), `GET /ebpf` every 2 seconds (CONCORD_EBPF_POLL_MS in
//! tests) and `Eb::sync` with the answer: the FAIL_MODE=closed guard by
//! interface or for everything, run/last_error while an uplink is not steered, the optional
//! features' fallbacks. (kited printed JSON events and `concordd ebpf run` read them; the core
//! keeps its data plane's state in `GET /ebpf` instead, which is what is rebuilt from here.)
//! Each pass tries the state lock once and skips when someone holds it (a start, stop or apply
//! changes the rules itself and ends with them consistent), so it never races `service rules
//! down` into leaving a guard behind. The same pass then drives Wi-Fi auto direct (wifidirect.rs)
//! with the lock let go: it reads the Wi-Fi name without it and takes it again only to switch.
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use super::Eb;
use crate::util::{Paths, STATE_LOCK};

fn interval() -> Duration {
    let ms = std::env::var("CONCORD_EBPF_POLL_MS").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(2000);
    Duration::from_millis(ms.max(50))
}

/// One pass: nothing while the helper rules are down.
pub fn tick(p: &Paths) {
    let dp = p.run.join("dataplane");
    if !dp.is_file() {
        return;
    }
    let c = {
        let Some(_g) = STATE_LOCK.take(p, Duration::ZERO) else { return };
        // (a stop may have taken the rules down while this pass waited for nothing)
        if !dp.is_file() {
            return;
        }
        let e = Eb::new(p);
        e.quiet.set(true);
        let c = e.core();
        e.sync(&c);
        // the device's apps changed (install, reinstall with a new appId, a clone or work
        // profile): resolve the uid file and the CN exclude file again; the core follows both
        // by mtime
        if apps_changed(p) {
            e.write_uids(false);
            crate::cnx::refresh(p, &crate::cnx::Ctx::from_device(p, &e.sel));
        } else if crate::cnx::missing(p) {
            // the CN exclude file went missing while the generation relies on it (X3)
            crate::cnx::refresh(p, &crate::cnx::Ctx::from_device(p, &e.sel));
        }
        c
    };
    // Wi-Fi auto direct (WIFI_DIRECT_SSIDS): the core's mode follows the Wi-Fi it is on. Run
    // after the state lock is let go: reading the Wi-Fi name may call `cmd wifi status` and
    // `dumpsys wifi` (up to 5 s each) and the core's controller; wifidirect::tick takes the lock
    // again only for the switch itself (findings F2-4).
    if matches!(c, super::Core::Up(_)) {
        crate::wifidirect::tick(p, &c);
    }
}

/// What says the installed apps changed: the mtimes of packages.list, /data/user_de and each
/// user's directory in it (a package installed for one user adds its directory there).
fn apps_stamp(p: &Paths) -> Vec<Option<SystemTime>> {
    let mt = |q: &std::path::Path| std::fs::metadata(q).and_then(|m| m.modified()).ok();
    let mut v = vec![mt(&p.pkg_list), mt(&p.user_de_dir)];
    if let Ok(rd) = std::fs::read_dir(&p.user_de_dir) {
        let mut users: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        users.sort();
        for u in &users {
            v.push(mt(u));
        }
    }
    v
}

static APPS: Mutex<Option<Vec<Option<SystemTime>>>> = Mutex::new(None);

/// true when the stamp moved since the last pass (not on the first one: the start resolved them)
fn apps_changed(p: &Paths) -> bool {
    stamp_moved(&APPS, apps_stamp(p))
}

fn stamp_moved(last: &Mutex<Option<Vec<Option<SystemTime>>>>, now: Vec<Option<SystemTime>>) -> bool {
    let mut g = last.lock().unwrap_or_else(|e| e.into_inner());
    let moved = g.as_ref().is_some_and(|l| *l != now);
    *g = Some(now);
    moved
}

pub fn start(p: Arc<Paths>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(interval());
        tick(&p);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_stamp_moves_on_change_only() {
        let last = Mutex::new(None);
        let t = |s: u64| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(s));
        assert!(!stamp_moved(&last, vec![t(1), t(2)]), "first pass: resolved at start");
        assert!(!stamp_moved(&last, vec![t(1), t(2)]));
        assert!(stamp_moved(&last, vec![t(3), t(2)]), "packages.list rewritten");
        assert!(!stamp_moved(&last, vec![t(3), t(2)]));
        assert!(stamp_moved(&last, vec![t(3), t(2), t(4)]), "a new user directory");
    }
}
