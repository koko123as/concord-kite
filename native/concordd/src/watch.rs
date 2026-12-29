//! The daemon's view of the core's eBPF data plane (started by `concordd serve`): while the
//! helper rules are up (run/dataplane), `GET /ebpf` every 2 seconds (CONCORD_EBPF_POLL_MS in
//! tests) and `Eb::sync` with the answer: the FAIL_MODE=closed guard by
//! interface or for everything, run/last_error while an uplink is not steered, the optional
//! features' fallbacks. (kited printed JSON events and `concordd ebpf run` read them; the core
//! keeps its data plane's state in `GET /ebpf` instead, which is what is rebuilt from here.)
//! Each pass tries the state lock once and skips when someone holds it (a start, stop or apply
//! changes the rules itself and ends with them consistent), so it never races `service rules
//! down` into leaving a guard behind. The same pass drives Wi-Fi auto direct (wifidirect.rs).
use std::sync::Arc;
use std::time::Duration;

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
    let Some(_g) = STATE_LOCK.take(p, Duration::ZERO) else { return };
    // (a stop may have taken the rules down while this pass waited for nothing)
    if !dp.is_file() {
        return;
    }
    let e = Eb::new(p);
    e.quiet.set(true);
    let c = e.core();
    e.sync(&c);
    // Wi-Fi auto direct (WIFI_DIRECT_SSIDS): the core's mode follows the Wi-Fi it is on
    if matches!(c, super::Core::Up(_)) {
        crate::wifidirect::tick(p, &c);
    }
}

pub fn start(p: Arc<Paths>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(interval());
        tick(&p);
    });
}
