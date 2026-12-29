//! Wi-Fi auto direct (WIFI_DIRECT_SSIDS, src/wifidirect.rs) end to end in `concordd serve`: the
//! daemon's eBPF watcher reads the core's default network (`GET /ebpf`) and mode (`GET /configs`),
//! the SSID from Android's `cmd wifi status` / `dumpsys wifi` (the multi-call stub answers
//! $T/wifi.cmd / $T/wifi.dumpsys; nl80211 is off with CONCORD_WIFI_NL80211=0), and switches the
//! core's mode with `PATCH /configs`. The core's controller is a stand-in whose mode lives in
//! $T/mode (a test writing it plays someone switching the mode on the panel).
mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;

const HOME_NET: &str = "table 1020: wlan0#30[192.168.1.5]";
const MOBILE_NET: &str = "table 1021: rmnet_data0#12[10.0.0.2]";

fn ebpf_status(net: &str) -> String {
    format!(
        concat!(
            r#"{{"running":true,"healthy":true,"missing":{{}},"lo_attached":true,"attached":[],"features":{{}},"#,
            r#""default_network":"{}","counters":{{}},"v6_active":false,"reattached":0,"generation":1,"#,
            r#""started_at":1767000000,"last_error":null,"config":{{"enable":true}},"events":[]}}"#
        ),
        net
    )
}

/// The core's controller: GET /ebpf (default network from $T/net), GET /configs (mode from
/// $T/mode), PATCH /configs (writes $T/mode); every request in $T/ctl.log as `METHOD path body`.
fn controller(port: u16, t: PathBuf) -> http::Server {
    http::serve_until_drop(port, move |mut s| {
        let Some(r) = http::read_request(&mut s) else { return };
        let body = String::from_utf8_lossy(&r.body).trim().to_string();
        append(t.join("ctl.log"), format!("{} {} {body}\n", r.method, r.path()));
        if r.header("Authorization") != Some("Bearer tok-wd-1") {
            return http::respond(&mut s, "HTTP/1.1", 401, &[], b"{}");
        }
        let js = [("Content-Type", "application/json")];
        match (r.method.as_str(), r.path()) {
            ("GET", "/ebpf") => {
                let b = ebpf_status(read(t.join("net")).trim());
                http::respond(&mut s, "HTTP/1.1", 200, &js, b.as_bytes())
            }
            ("GET", "/configs") => {
                let b = format!("{{\"mode\":\"{}\",\"log-level\":\"info\"}}", read(t.join("mode")).trim());
                http::respond(&mut s, "HTTP/1.1", 200, &js, b.as_bytes())
            }
            ("PATCH", "/configs") => {
                let re = Regex::new(r#""mode"\s*:\s*"([a-z]+)""#).unwrap();
                if let Some(c) = re.captures(&body) {
                    write(t.join("mode"), format!("{}\n", &c[1]));
                }
                http::respond(&mut s, "HTTP/1.1", 204, &[], b"")
            }
            _ => http::respond(&mut s, "HTTP/1.1", 404, &[], b"not found"),
        }
    })
}

struct Serve(Bg);
impl Drop for Serve {
    fn drop(&mut self) {
        kill(self.0.pid(), "TERM");
        let _ = self.0.wait();
    }
}

fn patches(t: &Path, mode: &str) -> usize {
    count(&t.join("ctl.log"), &format!("^PATCH /configs .*\"mode\":\"{mode}\""))
}

fn state(d: &Path) -> String {
    read(d.join("run/wifi_direct.json"))
}

fn connected(t: &Path, ssid: &str) {
    write(
        t.join("wifi.cmd"),
        format!(
            "Wifi is enabled\nWifi is connected to \"{ssid}\"\nWifiInfo: SSID: \"{ssid}\", BSSID: 02:00:00:00:00:00\n"
        ),
    );
}

#[test]
fn wifi_direct() {
    let mut c = Checks::new("wifi-direct");
    let tmp = Tmp::new("wd");
    let t = tmp.path().to_path_buf();
    let d = t.join("data");
    for s in ["scripts", "bin", "run"] {
        mkdirs(d.join(s));
    }
    mkdirs(t.join("bin"));
    let repo = repo();
    copy(repo.join("files/scripts/settings.def"), d.join("scripts/settings.def"));
    symlink(concordd(), d.join("bin/concordd"));
    let ini = d.join("settings.ini");
    copy(repo.join("files/settings.ini"), &ini);
    let (ctlp, wp) = (free_port(), free_port());
    sed_key(&ini, "CONTROLLER_PORT", &ctlp.to_string());
    sed_key(&ini, "WEB_PORT", &wp.to_string());
    set_ini(&ini, "WIFI_DIRECT_SSIDS", "\"Home 家里\"");
    write(d.join("token"), "tok-wd-1\n");
    write(d.join("run/gid_ok"), "1\n");
    // the helper rules are up (the watcher only runs then) and a core runs with pid 4242
    write(d.join("run/dataplane"), "ebpf\n");
    write(d.join("run/concord.pid"), "4242\n");
    write(t.join("calls"), "");
    write(t.join("ctl.log"), "");
    write(t.join("mode"), "rule\n");
    write(t.join("net"), HOME_NET);
    connected(&t, "Cafe");
    for p in ["cmd", "dumpsys", "ip", "iptables", "ip6tables", "tc", "pidof"] {
        stub(t.join("bin").join(p));
    }
    let _ctl = controller(ctlp, t.clone());
    let mut cmd = Command::new(d.join("bin/concordd"));
    cmd.arg("serve")
        .env("PATH", format!("{}:{}", t.join("bin").display(), std::env::var("PATH").unwrap_or_default()))
        .env("STUB_DIR", &t)
        .env("CONCORD_DIR", &d)
        .env("CONCORD_NO_SUPERVISE", "1")
        .env("CONCORD_EBPF_POLL_MS", "100")
        .env("CONCORD_WIFI_POLL_MS", "300")
        .env("CONCORD_WIFI_NL80211", "0")
        .env("TZ", "UTC0")
        .env_remove("CONCORD_LOCKED")
        .env_remove("CONCORD_CALLER");
    let _srv = Serve(Bg::spawn(&mut cmd));

    // ---- another Wi-Fi: read, nothing switched
    c.check(
        wait_until(50, || has(&t.join("calls"), "^cmd wifi status")),
        "reads the SSID with cmd wifi status",
        read(t.join("calls")),
    );
    c.check(wait_until(30, || state(&d).contains("\"ssid\":\"Cafe\"")), "state: the Wi-Fi seen (Cafe)", state(&d));
    sleep(0.5);
    c.check(patches(&t, "direct") == 0, "Cafe is not on the list: mode left alone", read(t.join("ctl.log")));

    // ---- a listed Wi-Fi: direct, the old mode remembered
    connected(&t, "Home");
    c.check(
        wait_until(50, || patches(&t, "direct") == 1),
        "Home: core switched to direct (PATCH /configs)",
        read(t.join("ctl.log")),
    );
    c.check(wait_until(20, || state(&d).contains("\"active\":true")), "state: active", state(&d));
    c.check(state(&d).contains("\"prevMode\":\"rule\""), "state: the mode to restore (rule)", state(&d));
    c.has(&d.join("run/service.log"), "wifi-direct: .*Home.*-> direct", "service.log says why the mode changed");
    sleep(0.5);
    c.check(patches(&t, "direct") == 1, "while there: switched only once", read(t.join("ctl.log")));

    // ---- leaving for mobile data (netchange): the old mode back
    write(t.join("net"), MOBILE_NET);
    c.check(
        wait_until(30, || patches(&t, "rule") == 1),
        "left the Wi-Fi: mode restored to rule",
        read(t.join("ctl.log")),
    );
    c.check(wait_until(20, || state(&d).contains("\"active\":false")), "state: not active after leaving", state(&d));

    // ---- back home, then someone picks global on the panel: never overridden
    write(t.join("net"), HOME_NET);
    c.check(wait_until(30, || patches(&t, "direct") == 2), "back home: direct again", read(t.join("ctl.log")));
    write(t.join("mode"), "global\n");
    c.check(
        wait_until(30, || state(&d).contains("\"manual\":true")),
        "manual mode change recorded (manual)",
        state(&d),
    );
    sleep(0.8);
    c.check(patches(&t, "direct") == 2, "manual choice kept while on that Wi-Fi", read(t.join("ctl.log")));
    write(t.join("net"), MOBILE_NET);
    c.check(wait_until(30, || state(&d).contains("\"manual\":false")), "leaving clears the manual mark", state(&d));
    c.check(
        patches(&t, "rule") == 1 && patches(&t, "global") == 0,
        "nothing restored over the manual choice",
        read(t.join("ctl.log")),
    );
    c.check(read(t.join("mode")).trim() == "global", "the user's global stays", read(t.join("mode")));

    // ---- home again, then the core restarts (new pid, profile mode rule back): direct again,
    // not taken for a manual change
    write(t.join("net"), HOME_NET);
    c.check(
        wait_until(30, || patches(&t, "direct") == 3),
        "home again: direct (old mode global)",
        read(t.join("ctl.log")),
    );
    c.check(wait_until(20, || state(&d).contains("\"prevMode\":\"global\"")), "state: global to restore", state(&d));
    write(d.join("run/concord.pid"), "4343\n");
    write(t.join("mode"), "rule\n");
    c.check(wait_until(30, || patches(&t, "direct") == 4), "core restarted: direct again", read(t.join("ctl.log")));
    c.check(
        wait_until(20, || state(&d).contains("\"manual\":false") && state(&d).contains("\"prevMode\":\"rule\"")),
        "restart is not a manual change; the profile's mode (rule) is what returns",
        state(&d),
    );
    // a profile applied over the controller (run/core.reloaded) is the same
    write(d.join("run/core.reloaded"), "1\n");
    write(t.join("mode"), "rule\n");
    c.check(wait_until(30, || patches(&t, "direct") == 5), "profile reloaded: direct again", read(t.join("ctl.log")));

    // ---- the name hidden (Android 10+ without location): state kept, the reason shown
    write(
        t.join("wifi.cmd"),
        "Wifi is enabled\nWifi is connected to <unknown ssid>\nWifiInfo: SSID: <unknown ssid>, BSSID: 02:00:00:00:00:00\n",
    );
    write(t.join("wifi.dumpsys"), "  mWifiInfo SSID: <unknown ssid>, BSSID: x, Supplicant state: COMPLETED\n");
    write(t.join("net"), "table 1020: wlan0#30[192.168.1.6]");
    c.check(wait_until(30, || state(&d).contains("定位")), "hidden SSID: the location note in the state", state(&d));
    c.has(&t.join("calls"), "^dumpsys wifi", "hidden SSID: dumpsys wifi asked too");
    c.check(state(&d).contains("\"active\":true"), "hidden SSID: still direct", state(&d));
    c.check(patches(&t, "rule") == 1, "hidden SSID: nothing restored", read(t.join("ctl.log")));
    // ---- no `cmd wifi status` (Android 10): dumpsys wifi gives the name
    write(t.join("wifi.cmd"), "Unknown command: status\n");
    write(t.join("wifi.dumpsys"), "  mWifiInfo SSID: \"家里\", BSSID: aa:bb, Supplicant state: COMPLETED, RSSI: -50\n");
    write(t.join("net"), "table 1020: wlan0#30[192.168.1.7]");
    c.check(wait_until(30, || state(&d).contains("\"source\":\"dumpsys\"")), "SSID from dumpsys wifi", state(&d));
    c.check(
        state(&d).contains("\"ssid\":\"家里\"") && state(&d).contains("\"active\":true"),
        "家里 is on the list: still direct",
        state(&d),
    );

    // ---- findings F2-4: the Wi-Fi name is read outside the state lock: a slow `dumpsys wifi`
    // (system_server busy; up to 5 s each for cmd and dumpsys) never keeps run/api.lock held, so
    // a start / stop / apply from the panel is not kept waiting by it
    write(t.join("wifi.dumpsys.slow"), "1500");
    let n = count(&t.join("calls"), "^dumpsys wifi");
    c.check(
        wait_until(50, || count(&t.join("calls"), "^dumpsys wifi") > n),
        "slow dumpsys wifi: asked",
        read(t.join("calls")),
    );
    let mut held = 0;
    for _ in 0..16 {
        if exists(d.join("run/api.lock")) {
            held += 1;
        }
        sleep(0.05);
    }
    c.check(
        held == 0 && !has(&t.join("calls"), "^dumpsys done"),
        "slow dumpsys wifi: the state lock is free while it runs",
        format!("api.lock seen {held} times\n{}", read(t.join("calls"))),
    );
    c.check(wait_until(50, || has(&t.join("calls"), "^dumpsys done")), "slow dumpsys wifi: answered", "");
    std::fs::remove_file(t.join("wifi.dumpsys.slow")).unwrap();
    sleep(0.5);
    c.check(
        state(&d).contains("\"ssid\":\"家里\"") && state(&d).contains("\"active\":true") && patches(&t, "rule") == 1,
        "slow dumpsys wifi: the pass still completes (家里, still direct)",
        state(&d),
    );

    // ---- findings F2-3: a name with spaces, written between single quotes in the setting
    set_ini(&ini, "WIFI_DIRECT_SSIDS", "\"Home 家里 'My Cafe 5G'\"");
    write(
        t.join("wifi.dumpsys"),
        "  mWifiInfo SSID: \"My Cafe 5G\", BSSID: aa:cc, Supplicant state: COMPLETED, RSSI: -55\n",
    );
    write(t.join("net"), "table 1020: wlan0#30[192.168.1.8]");
    c.check(
        wait_until(30, || state(&d).contains("\"ssid\":\"My Cafe 5G\"")),
        "SSID with spaces read (My Cafe 5G)",
        state(&d),
    );
    sleep(0.8);
    c.check(
        state(&d).contains("\"active\":true") && patches(&t, "rule") == 1,
        "'My Cafe 5G' (quoted, with spaces) is on the list: still direct, nothing restored",
        format!("{}\n{}", state(&d), read(t.join("ctl.log"))),
    );
    c.check(
        state(&d).contains("\"list\":\"Home 家里 'My Cafe 5G'\""),
        "state: the list as the setting writes it",
        state(&d),
    );

    // ---- the list emptied: the old mode back, the state forgotten
    set_ini(&ini, "WIFI_DIRECT_SSIDS", "\"\"");
    c.check(wait_until(30, || patches(&t, "rule") == 2), "list emptied: mode restored", read(t.join("ctl.log")));
    c.check(wait_until(30, || !exists(d.join("run/wifi_direct.json"))), "list emptied: state file removed", state(&d));
    let n = count(&t.join("ctl.log"), "^GET /configs");
    sleep(0.5);
    c.check(count(&t.join("ctl.log"), "^GET /configs") == n, "off: the core's mode is not polled", "");
    c.done();
}
