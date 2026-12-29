//! The data plane's concordd side against golden output plus targeted checks: the helper netfilter
//! rules (`concordd service rules up|down`, rules.rs, recorded from the old ebpf-rules.sh), the
//! core's `GET /ebpf` that `up`, `concordd ebpf status|diag` and the daemon read (the eBPF data
//! plane runs inside the concord core since the two-process change; kited and `concordd ebpf run`
//! are gone), and what concordd rebuilds from that status (FAIL_MODE=closed guard, last_error,
//! feature fallbacks; was driven by kited's JSON events). No device and no root: iptables, ip, tc
//! and pidof are played by the multi-call stub (common/stub.rs: symlinks named like the programs)
//! that records what they were asked to do; the core's controller is a stand-in that answers
//! `GET /ebpf` with $T/ebpf.json (404 without it, no answer with $T/ctl.off). (Was
//! tests/dataplane.sh.)
//! The helper rules are covered branch by branch: STUB_NOISE=1 makes every stub print a line on
//! stdout and stderr (shows which output each caller drops), STUB_FAIL=ERE makes matching calls
//! fail. UPDATE_GOLDEN=1 rewrites the golden file; GOLDEN_ONLY=1 stops after the golden comparison.
mod common;
use common::*;
use std::path::PathBuf;
use std::process::Command;

/// core-ebpf's `Status` as `GET /ebpf` serves it: running, lo hooked or not, the unsteered
/// interfaces (a JSON object ifname -> error), the features (a JSON object name -> state line)
/// and the last error (JSON: null or a string).
fn status(running: bool, lo: bool, missing: &str, features: &str, last_error: &str) -> String {
    let attached = if running {
        let mut a =
            String::from(r#"{"ifname":"wlan0","ifindex":26,"hook":"egress","prog":"kited_egress_eth","prio":1}"#);
        if lo {
            a.push_str(r#",{"ifname":"lo","ifindex":1,"hook":"ingress","prog":"kited_lo_ingress","prio":1}"#);
        }
        a
    } else {
        String::new()
    };
    let healthy = running && lo && missing == "{}";
    format!(
        concat!(
            r#"{{"running":{},"healthy":{},"missing":{},"lo_attached":{},"attached":[{}],"features":{},"#,
            r#""default_network":"wlan0","counters":{{"steered_tcp":12,"bypass_mark":3}},"v6_active":false,"#,
            r#""reattached":0,"generation":1,"started_at":1767000000,"last_error":{},"config":{{"enable":true}},"#,
            r#""events":[{{"time":1767000000,"event":"ready","pid":7}},{{"time":1767000001,"event":"healthy"}}]}}"#
        ),
        running,
        healthy,
        missing,
        lo && running,
        attached,
        features,
        last_error
    )
}

fn ok_status() -> String {
    status(true, true, "{}", "{}", "null")
}

fn with_features(f: &str) -> String {
    status(true, true, "{}", f, "null")
}

struct Dp {
    t: PathBuf,
    ts: String,
    d: PathBuf,
    ctlp: u16,
    env: Vec<(String, String)>,
    result: String,
}

impl Dp {
    fn tj(&self, p: &str) -> PathBuf {
        self.t.join(p)
    }
    fn calls(&self) -> PathBuf {
        self.t.join("calls")
    }
    fn setenv(&mut self, k: &str, v: Option<&str>) {
        self.env.retain(|(a, _)| a != k);
        if let Some(v) = v {
            self.env.push((k.into(), v.into()));
        }
    }
    fn setup(&mut self) {
        let (t, d) = (self.t.clone(), self.d.clone());
        rm(&d);
        rm(t.join("bin"));
        for f in ["calls", "ctl.log", "ctl.off"] {
            rm(t.join(f));
        }
        for s in ["scripts", "bin", "run"] {
            mkdirs(d.join(s));
        }
        mkdirs(t.join("bin"));
        mkdirs(t.join("modules"));
        write(self.calls(), "");
        write(t.join("ctl.log"), "");
        let repo = repo();
        copy(repo.join("files/scripts/settings.def"), d.join("scripts/settings.def"));
        // the reserved ranges come from bin/concordd settings list (the old ebpf.sh called it too)
        symlink(concordd(), d.join("bin/concordd"));
        // two apps; com.b is also installed for user 10 (work profile / app clone)
        write(
            t.join("packages.list"),
            "com.a 10123 0 /data/user/0/com.a default 3003\ncom.b 10200 0 /data/user/0/com.b default 3003\n",
        );
        mkdirs(t.join("user/0"));
        mkdirs(t.join("user/10/com.b"));
        let ini = d.join("settings.ini");
        copy(repo.join("files/settings.ini"), &ini);
        // the core's controller: the stand-in on this port (GET /ebpf -> $T/ebpf.json)
        sed_key(&ini, "CONTROLLER_PORT", &self.ctlp.to_string());
        write(d.join("run/gid_ok"), "1\n");
        write(d.join("token"), "tok-dp-7\n");
        // the core's data plane: running, every uplink and lo steered, no feature events
        self.core(Some(&ok_status()));
        mkdirs(t.join("chains"));
        // iptables / ip6tables: -N / -X / -S CHAIN keep chains/, "-S" prints <name>.S, -D fails;
        // ip: ip.out.<args> canned answers, ip4.rules / ip6.rules / route.<table>, rule / route
        // del fail; tc: tc.out.<args>; pidof: names in $PIDOF_RUNNING answer 4242
        for c in ["iptables", "ip6tables", "ip", "tc", "pidof"] {
            stub(t.join("bin").join(c));
        }
        for e in std::fs::read_dir(t.join("modules")).unwrap().flatten() {
            rm(e.path());
        }
        for e in std::fs::read_dir(t.join("chains")).unwrap().flatten() {
            rm(e.path());
        }
        for e in std::fs::read_dir(&t).unwrap().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("ip.out.") || n.starts_with("tc.out.") || n.starts_with("route.") {
                rm(e.path());
            }
        }
        for f in ["iptables.S", "ip6tables.S", "ip4.rules", "ip6.rules"] {
            rm(t.join(f));
        }
        let p = |s: &str| t.join(s).display().to_string();
        let path = format!("{}:{}", p("bin"), std::env::var("PATH").unwrap_or_default());
        let ds = d.display().to_string();
        self.env = vec![
            ("PATH".into(), path),
            // where the stubs record calls and find canned answers
            ("STUB_DIR".into(), self.ts.clone()),
            ("TZ".into(), "UTC0".into()),
            ("DIR".into(), ds.clone()),
            ("MODULES_DIR".into(), p("modules")),
            ("PIDOF_RUNNING".into(), String::new()),
            ("PKG_LIST".into(), p("packages.list")),
            ("USER_DIR".into(), p("user")),
            ("CONCORD_DIR".into(), ds),
            ("CONCORD_MODULES_DIR".into(), p("modules")),
            ("CONCORD_KITED_PIN_DIR".into(), p("pin")),
            ("CONCORD_PKG_LIST".into(), p("packages.list")),
            ("CONCORD_USER_DIR".into(), p("user")),
            // how long "up" waits for the core's data plane (15 s on the phone)
            ("CONCORD_EBPF_WAIT".into(), "2".into()),
        ];
    }
    fn ini(&self, k: &str, v: &str) {
        set_ini(&self.d.join("settings.ini"), k, v);
    }
    /// what the core's GET /ebpf answers: this body (200), or 404 (None)
    fn core(&self, body: Option<&str>) {
        match body {
            Some(b) => write(self.tj("ebpf.json"), b),
            None => rm(self.tj("ebpf.json")),
        }
    }
    /// `concordd service rules up|down` (the helper rules), `concordd ebpf ...` for anything else
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.d.join("bin/concordd"));
        match args.first() {
            Some(&"up") | Some(&"down") | Some(&"rules") => {
                c.args(["service", "rules"]).args(args.iter().filter(|a| **a != "rules"));
            }
            _ => {
                c.arg("ebpf").args(args);
            }
        }
        for k in ["CONCORD_CALLER", "CONCORD_LOCKED", "STUB_NOISE", "STUB_FAIL"] {
            c.env_remove(k);
        }
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c
    }
    fn ebpf(&self, args: &[&str]) -> Out {
        run(&mut self.cmd(args))
    }
    /// dp: run, output (stdout + stderr) in $T/out; true on success
    fn dp(&self, args: &[&str]) -> bool {
        let o = self.ebpf(args);
        write(self.tj("out"), o.both());
        o.rc == 0
    }
    /// `concordd serve` (no supervisor, no updater; the eBPF watcher every 100 ms), until dropped
    fn serve(&self) -> Serve {
        let wp = free_port();
        self.ini("WEB_PORT", &wp.to_string());
        let mut c = Command::new(self.d.join("bin/concordd"));
        c.arg("serve");
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c.env("CONCORD_NO_SUPERVISE", "1").env("CONCORD_EBPF_POLL_MS", "100");
        c.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        Serve(Bg::spawn(&mut c))
    }
    fn gnorm(&self, s: &str) -> String {
        let r = |p: &str| Regex::new(p).unwrap();
        let mut out = String::new();
        for line in s.lines() {
            let mut l = line.replace(&self.ts, "<T>");
            l = r(r"pid [0-9]+").replace_all(&l, "pid <N>").into_owned();
            l = r(r#""pid":[0-9]+"#).replace_all(&l, "\"pid\":<N>").into_owned();
            l = r(r"^\[[0-9-]* [0-9:]*\]").replace(&l, "[<time>]").into_owned();
            l = r(r"; parents: .*").replace(&l, "; parents: <p>").into_owned();
            l = r(r"\] concordd service rules ([a-z-]*): by ").replace(&l, "] <rules> $1: by ").into_owned();
            l = r(&format!(r":{}\b", self.ctlp)).replace_all(&l, ":<CTL>").into_owned();
            out.push_str(&l);
            out.push('\n');
        }
        out
    }
    fn gcase(&mut self, name: &str, args: &[&str]) {
        let log = self.d.join("run/service.log");
        let l0 = read(&log).lines().count();
        write(self.calls(), "");
        let o = self.ebpf(args);
        let mut r = format!("== {name} (exit {})\n", o.rc);
        for l in self.gnorm(&o.out).lines() {
            r.push_str(&format!("out: {l}\n"));
        }
        for l in self.gnorm(&o.err).lines() {
            r.push_str(&format!("err: {l}\n"));
        }
        if log.is_file() {
            let new: String = read(&log).lines().skip(l0).map(|l| format!("{l}\n")).collect();
            for l in self.gnorm(&new).lines() {
                r.push_str(&format!("log: {l}\n"));
            }
        }
        for l in self.gnorm(&read(self.calls())).lines() {
            r.push_str(&format!("call: {l}\n"));
        }
        for f in [
            "dataplane",
            "last_error",
            "ebpf.ignored",
            "ebpf.features",
            "ebpf.v6",
            "ebpf.v6fwd",
            "ebpf.failclosed",
            "ebpf.stale",
            "ebpf.share",
            "v6tproxy",
            "v6fake.addr",
            "kited/uids",
            "legacy_iptables.pending",
        ] {
            let p = self.d.join("run").join(f);
            if p.is_file() {
                for l in self.gnorm(&read(&p)).lines() {
                    r.push_str(&format!("file {f}: {l}\n"));
                }
            }
        }
        self.result.push_str(&r);
    }
    fn gup(&mut self, n: &str) {
        self.gcase(&format!("{n}: up"), &["up"]);
        self.gcase(&format!("{n}: status"), &["status"]);
        self.gcase(&format!("{n}: down"), &["down"]);
    }
}

/// a `concordd serve` that is stopped when dropped
struct Serve(Bg);

impl Drop for Serve {
    fn drop(&mut self) {
        kill(self.0.pid(), "TERM");
        let _ = self.0.wait();
    }
}

/// The core's controller (a stand-in): `GET /ebpf` answers $T/ebpf.json (404 when it is not
/// there), nothing at all while $T/ctl.off exists; every request is logged to $T/ctl.log with its
/// Authorization header.
fn controller(port: u16, t: PathBuf) -> http::Server {
    http::serve_until_drop(port, move |mut s| {
        if t.join("ctl.off").exists() {
            return;
        }
        let Some(r) = http::read_request(&mut s) else { return };
        let auth = r.header("Authorization").unwrap_or("None").to_string();
        append(t.join("ctl.log"), format!("{} {} auth={auth}\n", r.method, r.target));
        match (r.method.as_str(), r.path(), std::fs::read(t.join("ebpf.json"))) {
            ("GET", "/ebpf", Ok(b)) => {
                http::respond(&mut s, "HTTP/1.1", 200, &[("Content-Type", "application/json")], &b)
            }
            _ => http::respond(&mut s, "HTTP/1.1", 404, &[], b"not found"),
        }
    })
}

#[test]
fn dataplane() {
    let mut c = Checks::new("dataplane");
    let tmp = Tmp::new("dp");
    let t = tmp.path().to_path_buf();
    let mut g =
        Dp { t: t.clone(), ts: tmp.s(), d: t.join("data"), ctlp: free_port(), env: vec![], result: String::new() };
    let _ctl = controller(g.ctlp, t.clone());
    let repo = repo();
    let src = |f: &str| repo.join("native/concordd/src").join(f);
    let calls = g.calls();
    let d = g.d.clone();
    let slog = d.join("run/service.log");
    let le = d.join("run/last_error");
    let ign = d.join("run/ebpf.ignored");
    let out = t.join("out");
    let ctl_log = t.join("ctl.log");
    let feats = d.join("run/ebpf.features");
    let fcf = d.join("run/ebpf.failclosed");

    // ---------------------------------------------------------------- golden
    g.setup();
    g.gcase("status (helper rules down)", &["status"]);
    g.gcase("down (nothing running)", &["down"]);
    g.gcase("rules: bad command", &["rules", "nope"]);
    g.gcase("rules: no command", &["rules"]);
    g.gcase("ebpf: bad command (only status / diag left)", &["up-old"]);
    g.gcase("ebpf: no command", &[]);
    write(t.join("ctl.off"), "");
    g.gcase("status (core not answering)", &["status"]);
    g.gcase("up (core not answering)", &["up"]);
    rm(t.join("ctl.off"));
    g.setup();
    g.core(None);
    g.gcase("status (core without eBPF hooks: 404)", &["status"]);
    g.gcase("up (core without eBPF hooks: 404)", &["up"]);
    g.setup();
    g.core(Some(&status(
        false,
        false,
        "{}",
        "{}",
        "\"tc priority 1 on ifindex 1 ingress is already used by another filter (bpf sb_tc)\"",
    )));
    g.gcase("up (the core's data plane failed to start)", &["up"]);
    g.setup();
    for m in ["netproxy", "box_for_root", "box4magisk"] {
        mkdirs(t.join("modules").join(m));
    }
    write(t.join("modules/box4magisk/disable"), "");
    g.setenv("PIDOF_RUNNING", Some("netproxyd mihomo"));
    g.gcase("up (NetProxy and box running)", &["up"]);
    g.setenv("PIDOF_RUNNING", Some(""));
    g.setup();
    write(
        t.join("iptables.S"),
        "-A BOX_EXTERNAL -p tcp -j TPROXY --on-port 9898 --on-ip 0.0.0.0 --tproxy-mark 0x10000000/0xffffffff\n",
    );
    write(
        t.join("ip6tables.S"),
        "-A CONCORD_TP -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000\n-A X6 -p udp -j TPROXY --on-port 1 --tproxy-mark 0x1/0x1\n-A X7 -j TPROXY\n",
    );
    write(t.join("ip4.rules"), "8000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n8001:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n7990:\tfrom all fwmark 0x10000000/0x10000000 lookup 2026\n9000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0\n9999:\tfrom all fwmark 0x10000000/0x10000000 lookup 100\n10000:\tfrom all fwmark 0x40/0x40 lookup main\n");
    write(t.join("ip6.rules"), "9998:\tfrom all fwmark 0x8/0x8 lookup 101\n9997:\tfrom all lookup 102\n");
    write(t.join("route.2024"), "local default dev lo scope host\n");
    write(t.join("route.wlan0"), "default via 192.168.1.1 dev wlan0\n");
    write(t.join("route.100"), "local default dev lo scope host\n");
    write(t.join("route.101"), "local ::/0 dev lo metric 1024\n");
    g.gcase("up (foreign TPROXY rules and TProxy routing)", &["up"]);
    g.setup();
    g.ini("EBPF_STEER_MARK", "0x4000000");
    g.gcase("up (steer mark overlaps)", &["up"]);
    g.setup();
    g.ini("EBPF_STEER_MARK", "0");
    g.gcase("up (steer mark 0)", &["up"]);
    g.setup();
    g.ini("IPV6_FAKE", "1");
    g.ini("IPV6_TPROXY", "0");
    g.ini("FAKE6_PREFER", "bogus");
    g.ini("FAKE6", "2408:8207::5");
    g.gup("fake IPv6 without IPv6, bad FAKE6_PREFER / FAKE6");

    // happy path: DNS hijack, hotspot, BLOCK_IPV6, proxy-mode per-app list (two users)
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.ini("BLOCK_IPV6", "1");
    g.ini("PROXY_HOTSPOT", "1");
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.a com.b com.gone\"");
    g.setenv("CONCORD_CALLER", Some("test-runner"));
    g.gup("proxy apps + DNS + hotspot");
    g.setenv("CONCORD_CALLER", None);
    g.gcase("up again while running", &["up"]);
    g.gcase("down again", &["down"]);
    g.gcase("down when stopped", &["down"]);
    // bypass list, FAIL_MODE=closed: two uplinks without their filter -> per-uplink guard
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b com.gone\"");
    g.ini("FAIL_MODE", "closed");
    g.core(Some(&status(
        true,
        true,
        r#"{"wlan0":"x","rmnet_data0":"attach failed"}"#,
        "{}",
        "\"wlan0: x; rmnet_data0: attach failed\"",
    )));
    g.gup("bypass apps, fail closed, two uplinks not steered");
    // lo not hooked: everything blocked; a hotspot downstream without its filter is no uplink
    g.setup();
    g.ini("FAIL_MODE", "closed");
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.core(Some(&status(true, false, r#"{"ap0":"no clsact"}"#, "{}", "null")));
    g.gup("lo not hooked, hotspot downstream missing, proxy apps, fail closed");
    // IPv6: the core's IPv6 and fake IPv6 active, BLOCK_IPV6=0, bypass and proxy lists
    g.setup();
    g.ini("BLOCK_IPV6", "0");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b\"");
    g.core(Some(&with_features(r#"{"fake6":"active: tables 1020","v6":"active"}"#)));
    g.gup("IPv6 + fake IPv6 active, bypass apps");
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6_PREFER", "ipv6");
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.a com.b\"");
    g.core(Some(&with_features(r#"{"v6":"off: x","fake6":"inactive: no route"}"#)));
    g.gup("IPv6 off, fake IPv6 inactive, documentation prefix, proxy apps");
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6", "fd12:3456::1");
    g.core(Some(&with_features(r#"{"v6":"failed: verifier rejected kited_lo_ingress6: x","fake6":"failed: cannot create the dummy link concord6","shared6":"failed: verifier rejected kited_dn_eth6"}"#)));
    g.gup("IPv6 / fake IPv6 / hotspot IPv6 rejected");
    g.setup();
    g.ini("IPV6_TPROXY", "0");
    g.ini("IPV6_FAKE", "0");
    g.core(Some(&with_features(r#"{"v6":"active","fake6":"active"}"#)));
    g.gup("IPv6 features while IPv6 is off");
    // FAKE6_PREFER changed while running: the old address's hook goes
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6_PREFER", "ipv6");
    g.core(Some(&with_features(r#"{"fake6":"active","v6":"active"}"#)));
    g.gcase("fake IPv6 switch: up (ipv6)", &["up"]);
    g.ini("FAKE6_PREFER", "ipv4");
    g.gcase("fake IPv6 switch: up (ipv4)", &["up"]);
    write(d.join("run/v6fake.addr"), "fd99::7\n");
    g.gcase("fake IPv6 switch: down", &["down"]);
    // per-app and hotspot rejected: iptables fallbacks (bypass and proxy lists)
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.core(Some(&with_features(
        r#"{"uid":"failed: verifier rejected kited_egress_eth_u","shared":"failed: verifier rejected kited_dn_eth"}"#,
    )));
    g.gup("per-app / hotspot rejected, bypass apps");
    g.setup();
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.core(Some(&with_features(r#"{"uid":"active","shared":"active"}"#)));
    g.gup("per-app and hotspot active, proxy apps");
    // the core refuses at the start: no permission, with DNS hijack (the helper rules go again)
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.core(Some(&status(false, false, "{}", "{}", "\"permission denied: loading kited_lo_ingress (SELinux?)\"")));
    g.gcase("the core's data plane: no permission: up", &["up"]);
    // upgrade from the iptables data plane: the leftovers, once
    g.setup();
    write(d.join("run/v6fake.pid"), "999999999\n");
    write(d.join("run/v6fake.ifaces"), "wlan0\nconcord6\n");
    write(d.join("run/v6fake.en.wlan9"), "0\n");
    write(d.join("run/v6fwd"), "ap0\n");
    write(
        t.join("ip.out.-o_-6_addr"),
        "5: wlan1    inet6 2001:db8:c0c0::1/128 scope global \\       valid_lft forever\n6: concord6    inet6 2001:db8:c0c0::1/128 scope global\n7: wlan2    inet6 fd00::5/64 scope global\n",
    );
    write(d.join("run/legacy_iptables.pending"), format!("{}\n", now()));
    g.gcase("legacy clean-up: up", &["up"]);
    g.gcase("legacy clean-up: down", &["down"]);
    g.setup();
    g.ini("FAKE6", "fd77::1");
    write(d.join("run/ebpf.share"), "1\n");
    write(d.join("run/legacy_iptables.pending"), format!("{}\n", now()));
    g.gcase("legacy clean-up on down (own FAKE6, hotspot fallback on)", &["down"]);
    // diag: the network view (canned ip / tc answers)
    g.setup();
    g.ini("APP_MODE", "proxy");
    write(
        t.join("ip.out.-4_rule"),
        "0:\tfrom all lookup local\n7990:\tfrom all fwmark 0x10000000/0x10000000 lookup 2026\n",
    );
    write(t.join("ip.out.-4_route_show_table_all"), "default via 10.0.0.1 dev wlan0 table wlan0 proto static\n10.0.0.0/24 dev wlan0 table wlan0\ndefault dev dummy0 table 1003 proto static\n");
    write(
        t.join("ip.out.-4_route_get_1.1.1.1"),
        "1.1.1.1 via 10.0.0.1 dev wlan0 table wlan0 src 10.0.0.2 uid 0\n    cache\n",
    );
    write(
        t.join("ip.out.-o_link"),
        "1: lo: <LOOPBACK,UP> mtu 65536 qdisc noqueue state UNKNOWN\n3: dummy0: <BROADCAST> mtu 1500\n26: wlan0: <BROADCAST,UP> mtu 1500 qdisc mq state UP\n30: rmnet_data0@if2: <UP> mtu 1500\n31: v4-rmnet_data0: <UP> mtu 1472\n40: ap0: <UP> mtu 1500\n41: tun0: <UP> mtu 1500\n",
    );
    write(
        t.join("ip.out.-4_-o_addr"),
        "1: lo    inet 127.0.0.1/8 scope host lo\n26: wlan0    inet 10.0.0.2/24 brd 10.0.0.255 scope global wlan0\n",
    );
    write(t.join("ip.out.-6_rule"), "0:\tfrom all lookup local\n7990:\tfrom all fwmark 0x10000000/0x10000000 lookup 2026\n9000:\tfrom all fwmark 0x10063/0x1ffff lookup wlan0\n");
    write(t.join("ip.out.-6_route_show_table_2026"), "local default dev lo table 2026\n");
    write(
        t.join("ip.out.-6_addr_show_dev_concord6"),
        "50: concord6: <UP> mtu 1280\n    inet6 fd00:c0c0::1/128 scope global\n",
    );
    write(
        t.join("ip.out.-6_route_show_table_all"),
        "default dev concord6 table 1020 metric 1024\nfe80::/64 dev concord6 proto kernel\nlocal fd00:c0c0::1 dev concord6 table local\nfd00::/8 dev wlan0 table wlan0\n",
    );
    write(t.join("tc.out.filter_show_dev_lo_ingress"), "filter protocol all pref 1 bpf chain 0\nfilter protocol all pref 1 bpf chain 0 handle 0x1 kited_lo_ingress direct-action\n");
    write(
        t.join("tc.out.filter_show_dev_wlan0_egress"),
        "filter protocol all pref 1 bpf chain 0 handle 0x4b49 kited_egress_eth direct-action\n",
    );
    write(
        t.join("tc.out.filter_show_dev_ap0_ingress"),
        "filter protocol all pref 1 bpf chain 0 handle 0x1 kited_dn_eth direct-action\n",
    );
    write(d.join("run/kited/uids"), "10123\n10200\n");
    write(d.join("run/concord.log"), "[INFO] core started\n[ERROR] ebpf (8): tc priority 1 is used\n[INFO] ebpf: default network changed (a -> b): resetting the network\n");
    write(d.join("run/ebpf.failclosed"), "wlan0\n");
    write(d.join("run/ebpf.features"), "v6=active\n");
    write(&ign, "一条\n");
    write(d.join("run/dataplane"), "ebpf\n");
    g.core(Some(&status(
        true,
        true,
        r#"{"rmnet_data0":"attach failed: EBUSY"}"#,
        r#"{"uid":"active","v6":"inactive: the core does not listen on [::]:7893 (TCP)"}"#,
        "\"rmnet_data0: attach failed: EBUSY\"",
    )));
    g.gcase("diag", &["diag"]);
    g.gcase("status (state files, an uplink not steered)", &["status"]);

    // ---- the helper netfilter rules (were scripts/ebpf-rules.sh), every branch; recorded from
    // it: STUB_NOISE shows which output of each command is dropped, STUB_FAIL makes commands fail
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.ini("BLOCK_IPV6", "1");
    g.ini("PROXY_HOTSPOT", "1");
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.a com.b\"");
    g.setenv("STUB_NOISE", Some("1"));
    g.gup("rules, noise: proxy apps + DNS + hotspot + IPv6 fail-fast");
    write(d.join("run/legacy_iptables.pending"), format!("{}\n", now()));
    g.gcase("rules, noise: legacy clean-up on down", &["down"]);
    g.setenv("STUB_NOISE", None);
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.setenv("STUB_FAIL", Some("TPROXY --on-port"));
    g.core(Some(&with_features(
        r#"{"uid":"failed: again","shared":"failed: no sk_assign","fake6":"active","v6":"active","other":"active: m"}"#,
    )));
    g.gup("rules: hotspot TPROXY fallback unavailable, unknown feature");
    g.setenv("STUB_FAIL", None);
    g.setup();
    write(d.join("run/gid_ok"), "0\n");
    g.ini("DNS_HIJACK", "1");
    g.ini("FAIL_MODE", "closed");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("BLOCK_IPV6", "0");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.b\"");
    g.core(Some(&status(
        true,
        true,
        r#"{"wlan0":"x","rmnet_data0":"x"}"#,
        r#"{"fake6":"active: t","v6":"inactive"}"#,
        "\"x\"",
    )));
    g.gup("rules: gidrun not working, fail closed, IPv6 forced fail-fast");
    g.setup();
    g.ini("PROXY_HOTSPOT", "1");
    g.setenv("STUB_FAIL", Some(r"CONCORD_EB_OUT -m owner|FORWARD -i swlan\+"));
    g.gup("rules: owner match fails, one hotspot FORWARD reject fails");
    g.setup();
    g.setenv("STUB_FAIL", Some("mangle -I OUTPUT -j CONCORD_EB_OUT"));
    g.gcase("rules: OUTPUT hook fails: up", &["up"]);
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.setenv("STUB_FAIL", Some("nat -I OUTPUT -j CONCORD_EB_DNS"));
    g.gcase("rules: DNS hook fails: up", &["up"]);
    g.setup();
    g.setenv("STUB_FAIL", Some("-I OUTPUT -j CONCORD_EB_V6$"));
    g.gcase("rules: IPv6 fail-fast hook fails: up", &["up"]);
    g.setup();
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.a\"");
    g.setenv("STUB_FAIL", Some("-I OUTPUT -j CONCORD_EB_APP"));
    g.core(Some(&with_features(r#"{"uid":"failed: x"}"#)));
    g.gup("rules: per-app fallback hook fails");
    g.setenv("STUB_FAIL", None);
    g.setup();
    g.ini("BLOCK_IPV6", "0");
    g.ini("IPV6_TPROXY", "0");
    g.ini("PROXY_HOTSPOT", "1");
    g.core(Some(&with_features(r#"{"shared":"failed: x"}"#)));
    g.gup("rules: no IPv6 chain, hotspot fallback on");
    g.setup();
    g.ini("FAKE6", "2001:db8:c0c0::1");
    write(d.join("run/v6fake.pid"), "999999999\n");
    write(d.join("run/v6fake.en.wlan8"), "7\n");
    write(d.join("run/v6fake.en.wlan7"), "x\n");
    write(d.join("run/v6fake.en.rmnet0"), "");
    write(
        t.join("ip.out.-o_-6_addr"),
        "5: wlan1    inet6 2001:db8:c0c0::1/128 scope global\n5: wlan1    inet6 2001:db8:c0c0::1/128 scope global\n3: rmnet0    inet6 2001:db8:c0c0::1/128 scope global\n",
    );
    write(d.join("run/legacy_iptables.pending"), format!("{}\n", now()));
    g.setenv("STUB_NOISE", Some("1"));
    g.gcase("rules, noise: legacy clean-up (FAKE6 = the old address, several interfaces)", &["down"]);
    g.setenv("STUB_NOISE", None);

    let gold = repo.join("tests/dataplane/golden.txt");
    let result = g.result.clone();
    golden(
        &mut c,
        &gold,
        &result,
        "calls, output and state match the golden (helper rules recorded from the old scripts)",
        "differs from the golden:",
    );
    if std::env::var("GOLDEN_ONLY").as_deref() == Ok("1") {
        c.done();
        return;
    }

    // ---------------------------------------------------------------- static checks
    for f in [
        "tproxy.sh",
        "dataplane.sh",
        "v6fake.sh",
        "ebpf.sh",
        "ebpf-sup.sh",
        "ebpf-diag.sh",
        "apps.sh",
        "lib.sh",
        "ebpf-rules.sh",
    ] {
        c.check(!exists(repo.join("files/scripts").join(f)), format!("scripts/{f} removed"), "still shipped");
    }
    let refs = sh(&format!(
        "cd '{}' && grep -n 'dataplane\\.sh\\|tproxy\\.sh\\|v6fake\\.sh' native/concordd/src/*.rs ./*.sh 2>/dev/null | grep -v '/rules.rs:\\|/module.rs:\\|tests/dataplane\\.'",
        repo.display()
    ));
    c.check(
        refs.trim().is_empty(),
        "nothing calls tproxy.sh / dataplane.sh / v6fake.sh (only the upgrade clean-up names them)",
        format!("scripts still call the removed scripts: {refs}"),
    );
    c.check(
        read(src("service.rs")).contains("self.ebpf(\"up\")")
            && read(src("supervisor.rs")).contains("run_ebpf(&self.p, &[\"up\"]")
            && read(src("api.rs")).contains("run_ebpf(c.p, &[\"up\"]")
            && read(src("util.rs")).contains("c.args([\"service\", \"rules\"])"),
        "start / supervisor / panel bring up the helper rules (concordd service rules up)",
        "concordd service rules not called",
    );
    c.not(&repo.join("files/settings.ini"), "^DATAPLANE", "settings.ini: no DATAPLANE key");
    let installer = format!("{}{}", read(repo.join("customize.sh")), read(src("module.rs")));
    c.check(
        !installer.contains("DATAPLANE=iptables"),
        "the installer no longer adds DATAPLANE",
        "the installer still adds DATAPLANE=iptables",
    );
    let marks = run(Command::new("sh").arg("-c").arg(
        ". \"$1\"; used=$(( TPROXY_MARK | ROUTING_MARK | 0x20000 | 0x4000000 | 0x8000000 | 0x1fffff )); [ $(( EBPF_STEER_MARK & used )) -eq 0 ] && [ \"$TPROXY_PORT\" = 7893 ] && [ \"$EBPF_ROUTE_TABLE\" = 2026 ] && [ \"$EBPF_RULE_PREF\" = 7990 ]",
    ).arg("sh").arg(repo.join("files/settings.ini")));
    c.check(
        marks.rc == 0,
        "settings.ini: steer mark free of every other mark bit, port/table/pref",
        "settings.ini marks",
    );
    let e = read(src("ebpf.rs"));
    c.check(
        !e.contains("bin(\"kited\")") && !e.contains("\"ebpf\", \"run\"") && !e.contains("fn supervise"),
        "concordd starts no kited and no `concordd ebpf run` supervisor",
        "ebpf.rs still runs kited or its supervisor",
    );
    c.check(
        e.contains("\"GET\", \"/ebpf\""),
        "the data plane's state comes from the core's GET /ebpf",
        "ebpf.rs does not read GET /ebpf",
    );
    c.check(
        read(src("main.rs")).contains("ebpf::watch::start(p.clone())"),
        "serve follows the core's data plane (watch.rs)",
        "the watcher is not started",
    );
    // the data plane's source (native/core-ebpf, was native/kited): the same rules hold
    let kited_src: String = std::fs::read_dir(repo.join("native/core-ebpf/src"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().map(|x| x == "rs").unwrap_or(false))
        .map(|e| read(e.path()))
        .collect::<Vec<_>>()
        .join("\n");
    c.check(
        kited_src.contains("steer_mark: 0x1000_0000"),
        "kited default steer mark is 0x10000000",
        "kited default steer mark",
    );
    c.check(
        !kited_src.contains("del_clsact"),
        "kited never deletes a clsact qdisc",
        "kited still deletes a clsact qdisc",
    );
    c.check(
        kited_src.contains("FAKE6_IFNAME: &str = \"concord6\""),
        "kited manages the concord6 dummy link",
        "kited concord6",
    );
    // kited writes no IPv6 sysctl of a real interface (only conf/<FAKE6_IFNAME>)
    let conf: Vec<&str> =
        kited_src.lines().filter(|l| l.contains("net/ipv6/conf") && !l.contains("FAKE6_IFNAME")).collect();
    c.check(
        conf.is_empty(),
        "kited touches IPv6 sysctls of its own concord6 only",
        format!("kited names other IPv6 sysctls: {conf:?}"),
    );
    c.check(
        read(src("gen.rs")).contains("setting(&ini, \"IPV6_TPROXY\", \"0\") == \"1\""),
        "gen: IPV6_TPROXY makes the core speak IPv6",
        "gen IPv6",
    );
    c.check(
        has(&src("ebpf.rs"), "^use crate::apps") && read(src("apps.rs")).contains("pub fn pkg_uids"),
        "concordd ebpf uses apps.rs (pkg_uids / app_filter)",
        "apps.rs not used",
    );

    // ---------------------------------------------------------------- upgrade: DATAPLANE=iptables kept
    g.setup();
    g.ini("DATAPLANE", "iptables");
    let up = g.dp(&["up"]);
    c.check(
        up,
        "DATAPLANE=iptables (kept from an old settings.ini): eBPF comes up anyway",
        format!("up failed: {}", read(&out)),
    );
    c.has(&ctl_log, "GET /ebpf", "DATAPLANE=iptables: the core's eBPF data plane asked for");
    c.not(&calls, "TPROXY", "DATAPLANE=iptables: no TPROXY rules");
    c.check(
        read(d.join("run/dataplane")).trim() == "ebpf",
        "run/dataplane = ebpf",
        format!("run/dataplane: {}", read(d.join("run/dataplane"))),
    );
    c.not(&calls, "CONCORD_DIVERT", "no legacy clean-up without the upgrade marker");
    g.dp(&["down"]);

    // upgrade marker: the old data plane's leftovers and the old v6fake watcher, once
    g.setup();
    mkdirs(t.join("old"));
    write(
        t.join("old/v6fake.sh"),
        format!("#!/bin/sh\ntrap \"echo trap-ran > {}/v6fake.trap; exit 0\" TERM\nwhile :; do sleep 1; done\n", g.ts),
    );
    let mut watcher = Bg::spawn(Command::new("sh").arg(t.join("old/v6fake.sh")).arg("start"));
    let wpid = watcher.pid().to_string();
    write(d.join("run/v6fake.pid"), format!("{wpid}\n"));
    write(d.join("run/v6fake.ifaces"), "wlan0\n");
    write(d.join("run/v6fake.en.wlan9"), "0\n");
    write(d.join("run/legacy_iptables.pending"), format!("{}\n", now()));
    sleep(0.2);
    g.dp(&["up"]);
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_PRE", "upgrade: old mangle PREROUTING chain removed");
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_DIVERT", "upgrade: old DIVERT chain removed");
    c.has(&calls, "iptables -w 64 -t nat -X CONCORD_DNS_OUT", "upgrade: old DNS chain removed");
    c.has(&calls, "ip6tables -w 64 -t filter -X CONCORD_V6FAKE", "upgrade: old fake IPv6 chain removed");
    c.has(&calls, "ip6tables -w 64 -t mangle -X CONCORD6_OUT", "upgrade: old IPv6 TProxy chain removed");
    c.has(
        &calls,
        "ip rule del fwmark 0x1000000/0x1000000 table 2024 pref 8000",
        "upgrade: old ip rule (table 2024 pref 8000) removed",
    );
    c.has(&calls, "ip route flush table 2024", "upgrade: old local route table flushed");
    c.has(
        &calls,
        "ip -6 addr del 2001:db8:c0c0::1/128 dev wlan0",
        "upgrade: old fake address on a real interface removed",
    );
    sleep(0.3);
    let alive = watcher.alive() && read(format!("/proc/{wpid}/cmdline")).contains("v6fake");
    c.check(!alive, "upgrade: old v6fake watcher killed", "upgrade: old v6fake watcher still running");
    c.check(
        !exists(t.join("v6fake.trap")),
        "upgrade: old watcher killed with SIGKILL (its TERM clean-up cannot race the new fake IPv6)",
        "upgrade: old watcher's TERM trap ran",
    );
    c.check(
        !exists(d.join("run/legacy_iptables.pending"))
            && !exists(d.join("run/v6fake.pid"))
            && !exists(d.join("run/v6fake.en.wlan9")),
        "upgrade: clean-up runs once (marker and old state removed)",
        "upgrade: marker/old state left",
    );
    c.has(&slog, "leftovers of the removed iptables data plane", "upgrade: clean-up logged");
    write(&calls, "");
    g.dp(&["down"]);
    c.not(&calls, "CONCORD_DIVERT", "upgrade: second down does not repeat the clean-up");
    drop(watcher);

    // an r9 kited and its `concordd ebpf run` supervisor left running across an in-place upgrade:
    // "down" stops them (they would fight the core over the same hooks)
    g.setup();
    write(t.join("old/kited"), "#!/bin/sh\nwhile :; do sleep 1; done\n");
    chmod(t.join("old/kited"), 0o755);
    let mut oldk = Bg::spawn(&mut Command::new(t.join("old/kited")));
    sleep(0.2);
    write(d.join("run/kited.pid"), format!("{}\n", oldk.pid()));
    g.dp(&["down"]);
    sleep(0.3);
    c.check(!oldk.alive(), "upgrade: an old kited still running is stopped", "upgrade: old kited left running");
    c.check(!exists(d.join("run/kited.pid")), "upgrade: its pid file removed", "upgrade: kited.pid left");
    c.has(&slog, "eBPF data plane down", "upgrade: stopping it logged");

    // ---------------------------------------------------------------- eBPF happy path
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.ini("BLOCK_IPV6", "1");
    g.ini("PROXY_HOTSPOT", "1");
    g.ini("APP_MODE", "proxy");
    let up = g.dp(&["up"]);
    c.check(up, "ebpf: up succeeds", format!("ebpf: up failed: {}", read(&out)));
    for (p, m) in [
        ("iptables -w 64 -t mangle -A CONCORD_EB_OUT -m owner --gid-owner 3005 -j MARK --set-xmark 0x2020000/0x2020000", "ebpf: core gid gets the core mark (second guard)"),
        ("CONCORD_EB_DNS -p udp --dport 53 -j REDIRECT --to-ports 1153", "ebpf: DNS_HIJACK=1 -> nat 53 to DNS_PORT"),
        ("ip6tables -w 64 -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset", "ebpf: BLOCK_IPV6 fail-fast"),
        ("ip6tables -w 64 -A CONCORD_EB_V6 -p udp --dport 53 -j RETURN", "ebpf: IPv6 DNS (udp 53) let through (IPv6-only networks still resolve)"),
        ("ip6tables -w 64 -A CONCORD_EB_V6 -p tcp --dport 53 -j RETURN", "ebpf: IPv6 DNS (tcp 53) let through"),
        ("iptables -w 64 -t mangle -I OUTPUT -j CONCORD_EB_OUT", "ebpf: helper chain hooked into mangle OUTPUT"),
        ("iptables -w 64 -t nat -I OUTPUT -j CONCORD_EB_DNS", "ebpf: DNS chain hooked into nat OUTPUT"),
        ("iptables -w 64 -t mangle -X CONCORD_EB_OUT", "ebpf: up takes the helper rules down first"),
    ] {
        c.has(&calls, p, m);
    }
    c.not(
        &calls,
        "CONCORD_EB_V6 -d 64:ff9b::/96 -j RETURN",
        "ebpf: NAT64 64:ff9b::/96 not let through direct (rejected, apps fall back to IPv4)",
    );
    c.has(&ctl_log, "GET /ebpf auth=Bearer tok-dp-7$", "ebpf: up asks the core's GET /ebpf with the panel token");
    c.has(
        &slog,
        "eBPF data plane up (in the core): attached \\[wlan0 egress, lo ingress\\], missing \\[\\], generation 1",
        "ebpf: the core's hooks logged",
    );
    c.not(&calls, "kited", "ebpf: no kited is run");
    c.not(&calls, "TPROXY", "ebpf: no TPROXY rules");
    c.check(read(d.join("run/dataplane")).trim() == "ebpf", "ebpf: run/dataplane = ebpf", "ebpf: run/dataplane");
    c.check(!exists(d.join("run/ebpf.pid")), "ebpf: no supervisor pid file", "ebpf: run/ebpf.pid written");
    c.check(!exists(&feats), "ebpf: no features reported, none applied", format!("features: {}", read(&feats)));
    c.check(!exists(&le), "ebpf: no last_error", format!("last_error: {}", read(&le)));
    c.not(&ign, "热点", "ebpf: hotspot no longer reported as ignored");
    c.not(&ign, "应用分流", "ebpf: per-app no longer reported as ignored");
    c.has(
        &calls,
        "CONCORD_EB_DNS -m mark ! --mark 0x8000000/0x8000000 -j RETURN",
        "ebpf: DNS nat chain has the per-app filter (non-selected keep system DNS)",
    );
    c.has(
        &calls,
        "CONCORD_EB_V6 -m mark ! --mark 0x8000000/0x8000000 -j RETURN",
        "ebpf: IPv6 fail-fast chain has the per-app filter",
    );
    c.has(
        &calls,
        "iptables -w 64 -t nat -A CONCORD_EB_DNS_PRE -i ap+ -p udp --dport 53 -j REDIRECT --to-ports 1153",
        "ebpf: hotspot DNS -> DNS_PORT (nat PREROUTING)",
    );
    c.has(
        &calls,
        "ip6tables -w 64 -I FORWARD -i ap+ -j REJECT",
        "ebpf: BLOCK_IPV6 + hotspot: clients' IPv6 not taken is rejected",
    );
    let uids_f = d.join("run/kited/uids");
    let uids = read(&uids_f).replace('\n', " ");
    c.check(
        uids_f.is_file() && uids.is_empty(),
        "ebpf: proxy mode, empty PROXY_PACKAGES -> empty uid file (nothing proxied, as iptables mode)",
        format!("uid file: '{uids}'"),
    );
    // status: the core's view and the helper rules
    g.dp(&["status"]);
    c.has(&out, "dataplane: ebpf in the core (helper rules: ebpf)", "status: helper rules up");
    c.has(&out, "core: running yes, healthy yes, lo ingress attached, IPv6 inactive", "status: the core's data plane");
    c.has(&out, "  wlan0 egress kited_egress_eth prio 1", "status: attached hooks listed");
    c.has(&out, "counters: steered_tcp=12 bypass_mark=3", "status: the core's counters");
    write(&calls, "");
    g.dp(&["down"]);
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_EB_OUT", "ebpf down: helper chain removed");
    c.has(&calls, "ip6tables -w 64 -t filter -X CONCORD_EB_V6", "ebpf down: IPv6 chain removed");
    c.not(&calls, "kited", "ebpf down: no kited down (the core takes its own data plane down)");
    c.check(!exists(d.join("run/dataplane")), "ebpf down: run/dataplane cleared", "ebpf down: run/dataplane left");
    g.dp(&["status"]);
    c.has(&out, "helper rules: none", "status after down: helper rules down");

    // "up" waits for the core: not running yet, then running
    g.setup();
    g.core(Some(&status(false, false, "{}", "{}", "null")));
    let core_later = {
        let f = g.tj("ebpf.json");
        let body = ok_status();
        std::thread::spawn(move || {
            sleep(0.8);
            write(f, body);
        })
    };
    let up = g.dp(&["up"]);
    let _ = core_later.join();
    c.check(up, "up waits until the core reports its data plane running", format!("up: {}", read(&out)));
    c.check(count(&ctl_log, "GET /ebpf") > 1, "up asked the core again while it was starting", "up asked once");
    g.dp(&["down"]);

    // ---------------------------------------------------------------- IPv6 in eBPF mode
    // IPV6_TPROXY=1: until the core reports its IPv6 active, IPv6 fails fast (never direct); once
    // active the fail-fast chain goes. IPV6_FAKE is the core's (concord6 dummy link, feature
    // "fake6"): concordd only adds the fail-fast chain for the fake source while the core reports
    // it active.
    g.setup();
    g.ini("BLOCK_IPV6", "0");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.core(Some(&with_features(r#"{"fake6":"active: tables 1020","v6":"active"}"#)));
    g.dp(&["up"]);
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset",
        "ebpf: IPV6_TPROXY=1 + BLOCK_IPV6=0 fails IPv6 fast until the core's IPv6 is active",
    );
    c.has(&slog, "IPV6_TPROXY=1 with BLOCK_IPV6=0", "ebpf: forced IPv6 fail-fast logged");
    c.has(&slog, "the core takes apps' IPv6", "v6 active: handled");
    c.has(&calls, "ip6tables -w 64 -t filter -X CONCORD_EB_V6", "v6 active: fail-fast chain removed");
    c.has(
        &calls,
        "ip6tables -w 64 -I OUTPUT -s fd00:c0c0::1 -j CONCORD_EB_V6FAKE",
        "fake6 active: fast-fail chain for the fake source (FAKE6_PREFER=ipv4: the ULA) hooked into OUTPUT",
    );
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6FAKE -m owner --uid-owner 1029 -j REJECT",
        "IPV6_FAKE chain: clatd's fake-source IPv6 rejected (the core leaves it alone)",
    );
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6FAKE -m owner --gid-owner 3005 -j REJECT",
        "IPV6_FAKE chain: the core's fake-source IPv6 rejected",
    );
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6FAKE -d fc00::/7 -j REJECT",
        "IPV6_FAKE chain: reserved destinations rejected",
    );
    c.not(&calls, "CONCORD_EB_V6FAKE -d 64:ff9b::/96", "IPV6_FAKE chain: NAT64 is steered by the core, not rejected");
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6FAKE -p tcp --dport 53 -j REJECT",
        "IPV6_FAKE chain: DNS (not steered) rejected",
    );
    c.not(&calls, "v6fake", "no v6fake.sh, no shell watcher");
    c.not(&calls, "disable_ipv6\\|accept_ra", "real interfaces' IPv6 sysctls untouched");
    c.has(&feats, "fake6=active: tables 1020", "fake6 state recorded");
    let v6 = read(d.join("run/ebpf.v6"));
    c.check(v6.trim() == "active", "v6 state recorded", format!("v6 state: {v6}"));
    write(&calls, "");
    g.dp(&["down"]);
    c.has(&calls, "ip6tables -w 64 -t filter -X CONCORD_EB_V6FAKE", "down: IPV6_FAKE chain removed");
    c.check(!exists(&feats), "down: applied features forgotten", "down: run/ebpf.features left");

    // FAKE6_PREFER / FAKE6 (r8-fix31): which fake address the chain matches; the OUTPUT hook is
    // removed for the address it was added with (run/v6fake.addr), so a change while running
    // leaves nothing behind (the core gets the address from gen's ebpf: section)
    let fake6_up = |g: &mut Dp, prefer: &str, fake6: &str| {
        g.setup();
        g.ini("IPV6_TPROXY", "1");
        g.ini("IPV6_FAKE", "1");
        g.ini("FAKE6_PREFER", prefer);
        g.ini("FAKE6", fake6);
        g.core(Some(&with_features(r#"{"fake6":"active","v6":"active"}"#)));
        g.dp(&["up"]);
    };
    let addr = d.join("run/v6fake.addr");
    fake6_up(&mut g, "ipv6", "\"\"");
    c.has(
        &calls,
        "-I OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE",
        "FAKE6_PREFER=ipv6: hook for the documentation address (old behaviour)",
    );
    c.check(
        read(&addr).trim() == "2001:db8:c0c0::1",
        "applied fake address recorded in run/v6fake.addr",
        format!("run/v6fake.addr: {}", read(&addr)),
    );
    // the panel switches to ipv4 while running: concordd service rules up (= down with the
    // recorded address, up anew)
    g.ini("FAKE6_PREFER", "ipv4");
    write(&calls, "");
    g.dp(&["up"]);
    c.has(
        &calls,
        "ip6tables -w 64 -D OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE",
        "switch ipv6 -> ipv4: the old address's hook removed",
    );
    c.has(&calls, "-I OUTPUT -s fd00:c0c0::1 -j CONCORD_EB_V6FAKE", "switch: hook for the new address");
    c.check(
        read(&addr).trim() == "fd00:c0c0::1",
        "switch: run/v6fake.addr updated",
        format!("switch: v6fake.addr {}", read(&addr)),
    );
    // FAKE6 changed by hand to an address the module never knew, then down: the recorded one goes
    write(&addr, "fd99::7\n");
    write(&calls, "");
    g.dp(&["down"]);
    c.has(
        &calls,
        "ip6tables -w 64 -D OUTPUT -s fd99::7 -j CONCORD_EB_V6FAKE",
        "down: hook removed for the recorded address",
    );
    c.has(
        &calls,
        "ip6tables -w 64 -D OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE",
        "down: both built-in addresses cleaned too",
    );
    c.check(!exists(&addr), "down: run/v6fake.addr removed", "down: run/v6fake.addr left");
    c.has(&slog, "concordd service rules down: by", "down: who stopped the data plane is logged");
    // a valid own FAKE6 wins; an invalid one is ignored with a warning
    fake6_up(&mut g, "ipv4", "fd12:3456::1");
    c.has(&calls, "-I OUTPUT -s fd12:3456::1 -j CONCORD_EB_V6FAKE", "FAKE6 (valid ULA) replaces FAKE6_PREFER");
    g.dp(&["down"]);
    fake6_up(&mut g, "ipv6", "2408:8207::5");
    c.has(
        &calls,
        "-I OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE",
        "FAKE6 = real global address: ignored, FAKE6_PREFER used",
    );
    c.has(&ign, "FAKE6=2408:8207::5 不能用作假 IPv6 地址", "invalid FAKE6 reported");
    g.dp(&["down"]);
    fake6_up(&mut g, "ipv4", "fe80::1");
    c.has(&calls, "-I OUTPUT -s fd00:c0c0::1 -j CONCORD_EB_V6FAKE", "FAKE6 = link-local: ignored");
    g.dp(&["down"]);

    // fake6 failed (no dummy support): reported, no chain, real interfaces untouched
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.core(Some(&with_features(
        r#"{"v6":"active","fake6":"failed: cannot create the dummy link concord6: Operation not supported (no CONFIG_DUMMY?)"}"#,
    )));
    g.dp(&["up"]);
    c.has(&ign, "无 IPv6 网络也走 IPv6", "fake6 failed: reported in ebpf.ignored");
    c.has(&ign, "CONFIG_DUMMY", "fake6 failed: the core's reason shown");
    c.has(&ign, "没有改动真实网卡", "fake6 failed: says real interfaces are not touched");
    c.not(&calls, "-I OUTPUT -s .* -j CONCORD_EB_V6FAKE", "fake6 failed: no fake-source chain");
    g.dp(&["down"]);

    // the core's IPv6 rejected by the verifier: reported, fail fast stays, no fake IPv6
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.core(Some(&with_features(r#"{"v6":"failed: verifier rejected kited_lo_ingress6: x"}"#)));
    g.dp(&["up"]);
    c.has(&ign, "IPv6 透明代理", "v6 failed: reported in ebpf.ignored");
    c.has(&ign, "不会直连", "v6 failed: IPv6 fails fast, never direct");
    c.has(&ign, "无 IPv6 网络也走 IPv6", "v6 failed: fake IPv6 reported off");
    c.not(&calls, "-I OUTPUT -s .* -j CONCORD_EB_V6FAKE", "v6 failed: no fake-source chain");
    c.check(
        exists(t.join("chains/ip6tables.CONCORD_EB_V6")),
        "v6 failed: fail-fast chain kept",
        "v6 failed: fail-fast chain gone",
    );
    g.dp(&["down"]);

    // per-app and hotspot rejected by the verifier: only those fall back (iptables)
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.core(Some(&with_features(
        r#"{"uid":"failed: verifier rejected kited_egress_eth_u","shared":"failed: verifier rejected kited_dn_eth"}"#,
    )));
    g.dp(&["up"]);
    let u = read(&uids_f).replace('\n', " ");
    c.check(
        u == "10123 10200 1010200 ",
        "uid file: every package, every user (user 10: 1010200)",
        format!("uid file: '{u}'"),
    );
    c.has(
        &calls,
        "CONCORD_EB_APP -m owner --uid-owner 10123 -j MARK --set-xmark 0x2000000/0x2000000",
        "uid failed: iptables mark fallback for kept-out apps",
    );
    c.has(
        &calls,
        "CONCORD_EB_SHARE -p tcp -j TPROXY --on-port 7893",
        "shared failed: TPROXY fallback on downstream interfaces",
    );
    c.has(
        &calls,
        "iptables -w 64 -t mangle -I PREROUTING -i ap+ -j CONCORD_EB_SHARE",
        "shared fallback: only downstream interfaces",
    );
    c.has(&ign, "应用分流", "uid failed: reported");
    c.has(&ign, "代理热点", "shared failed: reported");
    write(&calls, "");
    g.dp(&["down"]);
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_EB_APP", "down: per-app fallback removed");
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_EB_SHARE", "down: hotspot fallback removed");
    g.setup();
    g.ini("BLOCK_IPV6", "0");
    g.ini("IPV6_TPROXY", "0");
    g.dp(&["up"]);
    c.not(
        &calls,
        "CONCORD_EB_V6 -p tcp -j REJECT",
        "ebpf: BLOCK_IPV6=0 + IPV6_TPROXY=0 leaves IPv6 alone (as in iptables mode)",
    );
    g.dp(&["down"]);

    // a package that is not installed is reported once per start; every start logs who asked
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.gone\"");
    g.ini("BLOCK_IPV6", "1");
    g.ini("DNS_HIJACK", "1");
    run(g.cmd(&["up"]).env("CONCORD_CALLER", "test-runner"));
    let n = count(&slog, "package not found: com.gone");
    c.check(n == 1, "missing package reported once per start", format!("missing package reported {n} times"));
    c.has(
        &slog,
        "concordd service rules up: by test-runner; parents: ",
        "start logged with its trigger (CONCORD_CALLER) and parent processes",
    );
    let u = read(&uids_f).replace('\n', " ");
    c.check(u == "10123 ", "uid file still written by up", format!("uid file: '{u}'"));
    g.dp(&["down"]);
    c.has(
        &slog,
        "concordd service rules down: by (not set); parents: [0-9]",
        "no CONCORD_CALLER: parents still name the caller",
    );

    // ---------------------------------------------------------------- following the core (serve)
    // FAIL_MODE=closed: an uplink without its filter -> last_error + a guard for that uplink only;
    // all steered again -> guard removed, our last_error cleared; lo not hooked -> everything
    // blocked; the core gone -> everything blocked, IPv6 fails fast again; back -> guard removed
    g.setup();
    g.ini("FAIL_MODE", "closed");
    g.ini("IPV6_TPROXY", "1");
    g.core(Some(&with_features(r#"{"v6":"active"}"#)));
    c.check(g.dp(&["up"]), "watch: helper rules up", format!("up: {}", read(&out)));
    c.check(
        read(d.join("run/ebpf.v6")).trim() == "active",
        "watch: the core's IPv6 applied at up",
        "watch: v6 not applied",
    );
    // (up blocked everything until the core answered: what follows is the watcher's work)
    write(&calls, "");
    let srv = g.serve();
    g.core(Some(&status(
        true,
        true,
        r#"{"rmnet_data0":"attach failed"}"#,
        r#"{"v6":"active"}"#,
        "\"rmnet_data0: attach failed\"",
    )));
    c.check(
        wait_for(&le, 50, "rmnet_data0: attach failed"),
        "watch: an unsteered uplink -> the core's reason in last_error",
        format!("watch: last_error {}", read(&le)),
    );
    c.check(
        wait_for(&calls, 30, "CONCORD_EB_FC_NEW -o rmnet_data0 -p tcp -j REJECT"),
        "watch: FAIL_MODE=closed blocks only the unsteered uplink",
        "watch: no per-uplink guard",
    );
    c.not(&calls, "CONCORD_EB_FC_NEW -p tcp -j REJECT", "watch: other uplinks not blocked");
    c.check(read(&fcf).trim() == "rmnet_data0", "watch: guard state recorded", format!("failclosed: {}", read(&fcf)));
    c.has(&slog, "WARN: core: not steered right now: rmnet_data0: attach failed", "watch: problem logged");
    write(&calls, "");
    g.core(Some(&with_features(r#"{"v6":"active"}"#)));
    c.check(
        wait_for(&slog, 50, "every uplink steered again"),
        "watch: all steered again logged",
        "watch: healthy not seen",
    );
    c.check(
        wait_until(30, || !exists(&le)),
        "watch: our last_error cleared",
        format!("last_error left: {}", read(&le)),
    );
    c.has(&calls, "iptables -w 64 -t filter -X CONCORD_EB_FC", "watch: guard removed");
    c.check(!exists(&fcf), "watch: guard state cleared", "watch: failclosed left");
    let l0 = count(&slog, "every uplink steered again");
    let n_fc = count(&calls, "CONCORD_EB_FC");
    sleep(0.5);
    c.check(
        count(&slog, "every uplink steered again") == l0 && count(&calls, "CONCORD_EB_FC") == n_fc,
        "watch: an unchanged status changes nothing",
        "watch: repeated work on an unchanged status",
    );
    write(&calls, "");
    g.core(Some(&status(true, false, "{}", r#"{"v6":"active"}"#, "null")));
    c.check(
        wait_for(&calls, 30, "CONCORD_EB_FC_NEW -p tcp -j REJECT --reject-with tcp-reset"),
        "watch: lo not hooked -> all IPv4 blocked",
        "watch: lo missing not guarded",
    );
    write(&calls, "");
    g.core(Some(&with_features(r#"{"v6":"active"}"#)));
    c.check(wait_until(30, || !exists(&fcf)), "watch: lo back -> guard removed", "watch: guard left after lo is back");
    write(&calls, "");
    write(t.join("ctl.off"), "");
    c.check(
        wait_for(&calls, 40, "CONCORD_EB_FC_NEW -p tcp -j REJECT --reject-with tcp-reset"),
        "watch: the core not answering -> all IPv4 blocked (nothing goes direct)",
        "watch: core gone not guarded",
    );
    c.check(
        wait_for(&slog, 30, "not taken by the core (the core's eBPF data plane is not running)"),
        "watch: the core gone -> IPv6 fails fast again",
        "watch: v6_off not run",
    );
    c.check(
        exists(t.join("chains/ip6tables.CONCORD_EB_V6")),
        "watch: fail-fast chain back while the core is gone",
        "watch: fail-fast chain missing",
    );
    c.has(&slog, "WARN: core: eBPF data plane not running", "watch: the core gone logged");
    rm(t.join("ctl.off"));
    c.check(wait_until(40, || !exists(&fcf)), "watch: the core back -> guard removed", "watch: guard left");
    c.check(
        wait_until(30, || read(d.join("run/ebpf.v6")).trim() == "active"),
        "watch: the core's IPv6 active again -> fail-fast chain removed",
        "watch: v6 not re-applied",
    );
    // a start / stop holds the state lock: the watcher leaves the rules alone meanwhile
    let holder = Bg::spawn(Command::new("sleep").arg("30"));
    // (the watcher takes and drops the lock on every pass: retry until the holder's pid stays)
    for _ in 0..20 {
        mkdirs(d.join("run/api.lock"));
        write(d.join("run/api.lock/pid"), format!("{}\n", holder.pid()));
        sleep(0.25);
        if read(d.join("run/api.lock/pid")).trim() == holder.pid().to_string() {
            break;
        }
    }
    write(&calls, "");
    g.core(Some(&status(true, false, "{}", r#"{"v6":"active"}"#, "null")));
    sleep(0.8);
    c.not(&calls, "CONCORD_EB_FC", "watch: state lock held -> no change");
    rm(d.join("run/api.lock"));
    drop(holder);
    c.check(
        wait_for(&calls, 30, "CONCORD_EB_FC_NEW -p tcp -j REJECT"),
        "watch: lock free again -> the change is applied",
        "watch: change not applied after the lock",
    );
    // `service rules down` from a terminal (no CONCORD_LOCKED) waits for the state lock
    // instead of changing the rules under a holder (or under the watcher's pass)
    let holder = Bg::spawn(Command::new("sleep").arg("30"));
    for _ in 0..20 {
        mkdirs(d.join("run/api.lock"));
        write(d.join("run/api.lock/pid"), format!("{}\n", holder.pid()));
        sleep(0.25);
        if read(d.join("run/api.lock/pid")).trim() == holder.pid().to_string() {
            break;
        }
    }
    write(&calls, "");
    let mut down = Bg::spawn(&mut g.cmd(&["down"]));
    sleep(1.0);
    c.not(&calls, "-X CONCORD_EB_OUT", "rules down from a terminal: waits while the state lock is held");
    rm(d.join("run/api.lock"));
    drop(holder);
    c.check(down.wait() == 0, "rules down from a terminal: runs once the lock is free", "rules down failed");
    c.has(&calls, "-X CONCORD_EB_OUT", "rules down from a terminal: helper rules removed after the wait");
    c.check(!exists(d.join("run/api.lock")), "rules down from a terminal: lock released", "lock left behind");
    // the helper rules down: the watcher stops asking
    g.dp(&["down"]);
    // (a pass already under way finishes; the module's callers run down under the state lock)
    sleep(0.3);
    let n0 = count(&ctl_log, "GET /ebpf");
    write(&calls, "");
    sleep(0.8);
    c.check(
        count(&ctl_log, "GET /ebpf") == n0 && !has(&calls, "CONCORD_EB_FC"),
        "watch: helper rules down -> the core is not asked, nothing changed",
        format!("watch: {} requests after down", count(&ctl_log, "GET /ebpf") - n0),
    );
    drop(srv);

    // a feature the core gives up at run time: its fallback follows; FAIL_MODE=open: no guard
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a\"");
    g.core(Some(&with_features(r#"{"uid":"active"}"#)));
    g.dp(&["up"]);
    let srv = g.serve();
    write(&calls, "");
    g.core(Some(&status(true, true, r#"{"wlan0":"x"}"#, r#"{"uid":"failed: verifier rejected"}"#, "\"wlan0: x\"")));
    c.check(
        wait_for(&calls, 40, "iptables -w 64 -t mangle -I OUTPUT -j CONCORD_EB_APP"),
        "watch: per-app selection given up at run time -> iptables fallback",
        "watch: no per-app fallback",
    );
    c.check(
        wait_for(&le, 30, "wlan0: x"),
        "watch: FAIL_MODE=open still reports the problem",
        "watch: open: no last_error",
    );
    c.not(&calls, "-A CONCORD_EB_FC", "watch: FAIL_MODE=open: no guard");
    write(&calls, "");
    g.core(Some(&with_features(r#"{"uid":"active"}"#)));
    c.check(
        wait_for(&calls, 40, "iptables -w 64 -t mangle -X CONCORD_EB_APP"),
        "watch: per-app selection back -> fallback removed",
        "watch: fallback left",
    );
    c.check(
        wait_until(30, || read(&feats).contains("uid=active")),
        "watch: applied feature recorded",
        "watch: features",
    );
    g.dp(&["down"]);
    drop(srv);

    // ---------------------------------------------------------------- diag / status
    g.setup();
    write(d.join("run/concord.log"), "[INFO] started\n[ERROR] ebpf (8): tc priority 1 is used\n");
    g.dp(&["diag"]);
    c.has(&out, "== ip -4 rule", "ebpf diag: ip rules");
    c.has(&out, "== IPv4 default routes", "ebpf diag: default routes");
    c.has(&out, "== settings", "ebpf diag: settings");
    c.has(&out, "core: running yes", "ebpf diag: the core's status");
    c.has(&out, "== route to 1.1.1.1", "ebpf diag: current gateway");
    c.has(&out, r#"{"time":1767000001,"event":"healthy"}"#, "ebpf diag: the core's last events");
    c.has(&out, "ebpf (8): tc priority 1 is used", "ebpf diag: the core's eBPF log lines");
    c.not(&out, "\\[INFO\\] started", "ebpf diag: other core log lines left out");
    let e = read(src("ebpf.rs"));
    c.check(
        e.contains("\" eth\", \" v4-\"") && e.contains("\"eth\", \"v4-\","),
        "ebpf diag: tc filters of v4-* (464XLAT) listed",
        "diag v4-*",
    );
    write(t.join("ctl.off"), "");
    g.dp(&["status"]);
    c.has(&out, "core: 核心的控制接口没有响应", "status: the core not answering said so");
    rm(t.join("ctl.off"));
    g.core(None);
    g.dp(&["status"]);
    c.has(&out, "404", "status: a core without eBPF hooks said so");
    let o = g.ebpf(&["up-old"]);
    c.check(
        o.rc == 1 && o.out.contains("usage: concordd ebpf status|diag"),
        "concordd ebpf: only status / diag",
        o.both(),
    );
    let o = g.ebpf(&["rules", "run"]);
    c.check(
        o.rc == 1 && o.out.contains("usage: concordd service rules up|down"),
        "service rules: only up / down",
        o.both(),
    );

    // ---------------------------------------------------------------- refusals (never fall back)
    g.setup();
    g.core(None);
    c.check(!g.dp(&["up"]), "core without eBPF: up refused", "core without eBPF: up should fail");
    c.has(&le, "GET /ebpf 返回 404", "core without eBPF: reason in last_error");
    c.has(&le, "模块拒绝启动", "core without eBPF: last_error says the module refuses to start");
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_EB_OUT", "core without eBPF: helper rules removed again");
    c.check(!exists(d.join("run/dataplane")), "core without eBPF: run/dataplane not written", "dataplane written");
    c.has(&slog, "the core's eBPF data plane is not running", "core without eBPF: logged");

    g.setup();
    g.core(Some(&status(
        false,
        false,
        "{}",
        "{}",
        "\"tc priority 1 on ifindex 1 ingress is already used by another filter (bpf sb_tc)\"",
    )));
    let t0 = std::time::Instant::now();
    c.check(!g.dp(&["up"]), "the core's start failed: up refused", "start failure: up should fail");
    c.check(
        t0.elapsed().as_secs_f64() < 1.8,
        "the core's start failed: refused without waiting",
        "start failure: waited",
    );
    c.has(&le, "already used by another filter", "start failure: the core's message in last_error");
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_EB_OUT", "start failure: helper rules removed again");

    g.setup();
    write(t.join("ctl.off"), "");
    c.check(!g.dp(&["up"]), "core not answering: up refused", "core not answering: up should fail");
    c.has(&le, "核心的控制接口没有响应", "core not answering: reason in last_error");
    rm(t.join("ctl.off"));

    g.setup();
    mkdirs(t.join("modules/netproxy"));
    g.setenv("PIDOF_RUNNING", Some("netproxyd"));
    c.check(!g.dp(&["up"]), "NetProxy running: up refused", "NetProxy running: up should fail");
    c.has(&le, "netproxy", "NetProxy running: named in last_error");
    c.has(&slog, "eBPF data plane refused", "NetProxy running: logged");
    c.not(&ctl_log, "GET /ebpf", "refused before the core is asked");
    write(t.join("modules/netproxy/disable"), "");
    c.check(g.dp(&["up"]), "NetProxy disabled: no conflict", format!("NetProxy disabled: {}", read(&out)));
    g.dp(&["down"]);
    rm(t.join("modules/netproxy"));
    mkdirs(t.join("modules/box_for_root"));
    g.setenv("PIDOF_RUNNING", Some("mihomo"));
    c.check(!g.dp(&["up"]), "box_for_root running: refused", "box_for_root + mihomo should conflict");
    g.setenv("PIDOF_RUNNING", Some(""));
    c.check(g.dp(&["up"]), "box_for_root installed but not running: no conflict", format!("box idle: {}", read(&out)));
    g.dp(&["down"]);

    g.setup();
    write(
        t.join("iptables.S"),
        "-A BOX_EXTERNAL -p tcp -j TPROXY --on-port 9898 --on-ip 0.0.0.0 --tproxy-mark 0x10000000/0xffffffff\n",
    );
    c.check(!g.dp(&["up"]), "foreign TPROXY rule: refused", "foreign TPROXY rule should conflict");
    write(t.join("iptables.S"), "-A CONCORD_TP -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000\n");
    c.check(
        g.dp(&["up"]),
        "own TPROXY rule (leftover of the old iptables data plane): no conflict",
        format!("own TPROXY rule: {}", read(&out)),
    );
    g.dp(&["down"]);

    g.setup();
    write(t.join("ip4.rules"), "8000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n9000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0\n");
    write(t.join("route.2024"), "local default dev lo scope host\n");
    write(t.join("route.wlan0"), "default via 192.168.1.1 dev wlan0\n");
    c.check(g.dp(&["up"]), "own ip rule + Android rules: no conflict", format!("own ip rule: {}", read(&out)));
    g.dp(&["down"]);
    append(t.join("ip4.rules"), "9999:\tfrom all fwmark 0x10000000/0x10000000 lookup 100\n");
    write(t.join("route.100"), "local default dev lo scope host\n");
    c.check(
        !g.dp(&["up"]),
        "foreign TProxy routing (fwmark -> local default dev lo): refused",
        "foreign TProxy routing should conflict",
    );
    c.has(&out, "lookup 100", "foreign TProxy routing: rule shown");

    g.setup();
    g.ini("EBPF_STEER_MARK", "0x4000000");
    c.check(!g.dp(&["up"]), "steer mark overlapping 0x4000000: refused", "overlapping steer mark should be refused");
    c.has(&le, "EBPF_STEER_MARK=0x4000000", "steer mark: named in last_error");
    // (panel API: the DATAPLANE no-op is covered by tests/api.rs against concordd)
    c.done();
}
