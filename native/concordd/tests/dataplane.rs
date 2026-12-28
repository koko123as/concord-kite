//! The data plane (`concordd ebpf` / `concordd apps`, eBPF only since r8-fix29) against golden
//! output recorded from the old ebpf.sh / ebpf-sup.sh / ebpf-diag.sh / apps.sh, plus targeted
//! checks. No device and no root: iptables, ip, tc, pidof and bin/kited are stubs that record what
//! they were asked to do. (Was tests/dataplane.sh.)
//! The helper netfilter rules (rules.rs, was scripts/ebpf-rules.sh) are covered branch by branch:
//! STUB_NOISE=1 makes every stub print a line on stdout and stderr (shows which output each caller
//! drops), STUB_FAIL=ERE makes matching calls fail. UPDATE_GOLDEN=1 rewrites the golden file;
//! GOLDEN_ONLY=1 stops after the golden comparison.
mod common;
use common::*;
use std::path::PathBuf;
use std::process::Command;

fn kited_stub(t: &str) -> String {
    format!(
        r#"#!/bin/sh
echo "kited $*" >> "{t}/calls"
case "$1" in
  probe)
    rc=${{KITED_PROBE_RC:-0}}
    if [ "$rc" = 0 ]; then echo '{{"checks":[{{"critical":true,"detail":"3 tc programs loaded","name":"bpf_load","ok":true}}],"ok":true,"version":"0.1.0"}}'
    else echo '{{"checks":[{{"critical":true,"detail":"verifier rejected kited_lo_ingress: unknown func bpf_sk_assign","name":"bpf_load","ok":false}},{{"critical":true,"detail":"no other ip rule matches","name":"steer_mark_unused","ok":true}}],"ok":false,"version":"0.1.0"}}'; fi
    exit $rc ;;
  up)
    echo "kited-env TZ=${{TZ:-unset}}" >> "{t}/calls"
    if [ "${{KITED_UP_RC:-0}}" != 0 ]; then
      echo "{{\"code\":$KITED_UP_RC,\"event\":\"error\",\"message\":\"tc priority 1 on ifindex 1 ingress is already used by another filter (bpf sb_tc)\"}}"
      exit $KITED_UP_RC
    fi
    echo $$ > "{t}/kited.up.pid"
    trap 'exit 0' TERM
    n=$(cat "{t}/kited.starts" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "{t}/kited.starts"
    echo '{{"event":"ready","ifaces":["wlan0"],"missing":[],"pid":'$$'}}'
    # first start only: extra events, then optionally exit with KITED_EXIT_AFTER
    if [ "$n" = 1 ]; then
      [ -f "{t}/kited.events.in" ] && cat "{t}/kited.events.in"
      if [ -n "${{KITED_EXIT_AFTER:-}}" ]; then sleep 0.3; exit "$KITED_EXIT_AFTER"; fi
    fi
    while :; do sleep 1; done ;;
  down)
    echo "kited-down-env TZ=${{TZ:-unset}}" >> "{t}/calls"
    p=$(cat "{t}/kited.up.pid" 2>/dev/null); [ -n "$p" ] && kill "$p" 2>/dev/null; rm -f "{t}/kited.up.pid"
    echo '{{"down":true}}' ;;
  status) echo "kited status stub" ;;
esac
"#
    )
}

fn ipt_stub(t: &str, c: &str) -> String {
    format!(
        r#"#!/bin/sh
echo "{c} $*" >> "{t}/calls"
# STUB_NOISE=1: a line on stdout and on stderr for every call (shows which output each caller
# drops); STUB_FAIL=ERE: calls matching it fail
[ "${{STUB_NOISE:-0}}" = 1 ] && {{ echo "{c} out: $*"; echo "{c} err: $*" >&2; }}
if [ -n "${{STUB_FAIL:-}}" ] && printf '%s\n' "{c} $*" | grep -qE -- "$STUB_FAIL"; then echo "{c}: forced failure" >&2; exit 1; fi
# chains created/deleted, so "-S CHAIN" answers whether one exists
prev=; for a in "$@"; do
  case "$prev" in
    -N) touch "{t}/chains/{c}.$a" ;;
    -X) rm -f "{t}/chains/{c}.$a" ;;
    -S) [ -f "{t}/chains/{c}.$a" ] && exit 0 || exit 1 ;;
  esac
  prev=$a
done
case " $* " in
  *" -S ") cat "{t}/{c}.S" 2>/dev/null ;;
  *" -D "*) exit 1 ;;   # nothing to delete (callers loop "while -D")
esac
exit 0
"#
    )
}

fn ip_stub(t: &str) -> String {
    format!(
        r#"#!/bin/sh
echo "ip $*" >> "{t}/calls"
[ "${{STUB_NOISE:-0}}" = 1 ] && {{ echo "ip out: $*"; echo "ip err: $*" >&2; }}
if [ -n "${{STUB_FAIL:-}}" ] && printf '%s\n' "ip $*" | grep -qE -- "$STUB_FAIL"; then echo "ip: forced failure" >&2; exit 1; fi
# canned output for a command line: ip.out.<arguments, spaces and slashes as _>
f="{t}/ip.out.$(echo "$*" | tr ' /' '__')"; [ -f "$f" ] && {{ cat "$f"; exit 0; }}
case "$*" in
  "-4 rule show") cat "{t}/ip4.rules" 2>/dev/null ;;
  "-6 rule show") cat "{t}/ip6.rules" 2>/dev/null ;;
  *"rule del"*) exit 1 ;;   # nothing to delete (callers loop "while ip rule del")
  *"route del"*) exit 1 ;;
  *"route show table"*) t=$(echo "$*" | awk '{{print $NF}}'); cat "{t}/route.$t" 2>/dev/null ;;
esac
exit 0
"#
    )
}

struct Dp {
    t: PathBuf,
    ts: String,
    d: PathBuf,
    ctlp: u16,
    env: Vec<(String, String)>,
    result: String,
    gq: u32,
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
        let ts = self.ts.clone();
        rm(&d);
        rm(t.join("bin"));
        for f in ["calls", "kited.starts", "kited.up.pid"] {
            rm(t.join(f));
        }
        for s in ["scripts", "bin", "run"] {
            mkdirs(d.join(s));
        }
        mkdirs(t.join("bin"));
        mkdirs(t.join("modules"));
        write(self.calls(), "");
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
        // nothing answers on the controller port (the network-change reset reports "no answer")
        sed_key(&ini, "CONTROLLER_PORT", &self.ctlp.to_string());
        write(d.join("run/gid_ok"), "1\n");
        // kited stub: probe -> $KITED_PROBE_RC, up -> ready (or $KITED_UP_RC), down -> stop "up"
        write_exec(d.join("bin/kited"), &kited_stub(&ts));
        mkdirs(t.join("chains"));
        for c in ["iptables", "ip6tables"] {
            write_exec(t.join("bin").join(c), &ipt_stub(&ts, c));
        }
        write_exec(t.join("bin/ip"), &ip_stub(&ts));
        write_exec(
            t.join("bin/tc"),
            &format!("#!/bin/sh\necho \"tc $*\" >> \"{ts}/calls\"\nf=\"{ts}/tc.out.$(echo \"$*\" | tr ' /' '__')\"; [ -f \"$f\" ] && cat \"$f\"\nexit 0\n"),
        );
        write_exec(
            t.join("bin/pidof"),
            &format!("#!/bin/sh\necho \"pidof $*\" >> \"{ts}/calls\"\nfor n in $PIDOF_RUNNING; do [ \"$n\" = \"$1\" ] && {{ echo 4242; exit 0; }}; done\nexit 1\n"),
        );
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
        for f in ["kited.events.in", "iptables.S", "ip6tables.S", "ip4.rules", "ip6.rules"] {
            rm(t.join(f));
        }
        let p = |s: &str| t.join(s).display().to_string();
        let path = format!("{}:{}", p("bin"), std::env::var("PATH").unwrap_or_default());
        let ds = d.display().to_string();
        self.env = vec![
            ("PATH".into(), path),
            ("TZ".into(), "UTC0".into()),
            ("DIR".into(), ds.clone()),
            ("MODULES_DIR".into(), p("modules")),
            ("PIDOF_RUNNING".into(), String::new()),
            ("KITED_PIN_DIR".into(), p("pin")),
            ("PKG_LIST".into(), p("packages.list")),
            ("USER_DIR".into(), p("user")),
            ("CONCORD_DIR".into(), ds),
            ("CONCORD_MODULES_DIR".into(), p("modules")),
            ("CONCORD_KITED_PIN_DIR".into(), p("pin")),
            ("CONCORD_PKG_LIST".into(), p("packages.list")),
            ("CONCORD_USER_DIR".into(), p("user")),
        ];
    }
    fn ini(&self, k: &str, v: &str) {
        set_ini(&self.d.join("settings.ini"), k, v);
    }
    fn ebpf_cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.d.join("bin/concordd"));
        c.arg("ebpf").args(args);
        for k in [
            "CONCORD_CALLER",
            "CONCORD_LOCKED",
            "KITED_PROBE_RC",
            "KITED_UP_RC",
            "KITED_EXIT_AFTER",
            "STUB_NOISE",
            "STUB_FAIL",
        ] {
            c.env_remove(k);
        }
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c
    }
    fn ebpf(&self, args: &[&str]) -> Out {
        run(&mut self.ebpf_cmd(args))
    }
    /// dp: run, output (stdout + stderr) in $T/out; true on success
    fn dp(&self, args: &[&str]) -> bool {
        let o = self.ebpf(args);
        write(self.tj("out"), o.both());
        o.rc == 0
    }
    fn events(&self, ev: &[&str]) {
        write(self.tj("kited.events.in"), ev.iter().map(|e| format!("{e}\n")).collect::<String>());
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
            l = r(r"\] ebpf\.sh ([a-z-]*): by ").replace(&l, "] <ebpf> $1: by ").into_owned();
            l = r(r"\] concordd ebpf ([a-z-]*): by ").replace(&l, "] <ebpf> $1: by ").into_owned();
            l = r(r"^usage: [^ ]*ebpf\.sh ").replace(&l, "usage: <ebpf> ").into_owned();
            l = r(r"^usage: concordd ebpf ").replace(&l, "usage: <ebpf> ").into_owned();
            l = r(&format!(r":{}\b", self.ctlp)).replace_all(&l, ":<CTL>").into_owned();
            out.push_str(&l);
            out.push('\n');
        }
        out
    }
    fn fsize(&self) -> u64 {
        ["calls", "data/run/service.log", "data/run/kited.events"]
            .iter()
            .map(|f| std::fs::metadata(self.t.join(f)).map(|m| m.len()).unwrap_or(0))
            .sum()
    }
    /// wait until nothing writes the call log, service.log or the event file for GQ tenths of a
    /// second (at most 15 s)
    fn settle(&self) {
        let mut s = self.fsize();
        let (mut q, mut i) = (0, 0);
        while q < self.gq && i < 150 {
            sleep(0.1);
            let z = self.fsize();
            if z == s {
                q += 1;
            } else {
                q = 0;
                s = z;
            }
            i += 1;
        }
    }
    fn gcase(&mut self, name: &str, args: &[&str]) {
        let log = self.d.join("run/service.log");
        let l0 = read(&log).lines().count();
        write(self.calls(), "");
        let o = self.ebpf(args);
        self.settle();
        let mut r = format!("== {name} (exit {})\n", o.rc);
        for l in self.gnorm(&o.out).lines() {
            r.push_str(&format!("out: {l}\n"));
        }
        for l in self.gnorm(&o.err).lines() {
            r.push_str(&format!("err: {l}\n"));
        }
        if log.is_file() {
            let new: String = read(&log).lines().skip(l0).map(|l| format!("{l}\n")).collect();
            let mut lines: Vec<String> = self.gnorm(&new).lines().map(String::from).collect();
            // (cases with kited events sort their log lines: the supervisor and "up" write them
            // concurrently; sort(1) in the C locale)
            if self.tj("kited.events.in").is_file() {
                lines.sort();
            }
            for l in lines {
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
            "ebpf.share",
            "v6tproxy",
            "v6fake.addr",
            "kited.rc",
            "kited.events",
            "ebpf.probe.json",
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

#[test]
fn dataplane() {
    need(&["python3"]);
    let mut c = Checks::new("dataplane");
    let tmp = Tmp::new("dp");
    let t = tmp.path().to_path_buf();
    let mut g = Dp {
        t: t.clone(),
        ts: tmp.s(),
        d: t.join("data"),
        ctlp: free_port(),
        env: vec![],
        result: String::new(),
        gq: 6,
    };
    let repo = repo();
    let src = |f: &str| repo.join("native/concordd/src").join(f);
    let calls = g.calls();
    let d = g.d.clone();
    let slog = d.join("run/service.log");
    let le = d.join("run/last_error");
    let ign = d.join("run/ebpf.ignored");
    let out = t.join("out");

    // ---------------------------------------------------------------- golden
    g.setup();
    g.gcase("check (defaults)", &["check"]);
    g.gcase("ignored (defaults)", &["ignored"]);
    g.gcase("status (stopped)", &["status"]);
    g.gcase("down (nothing running)", &["down"]);
    g.gcase("bad command", &["nope"]);
    g.gcase("no command", &[]);
    g.setup();
    g.setenv("KITED_PROBE_RC", Some("4"));
    g.gcase("check (probe fails)", &["check"]);
    g.gcase("up (probe fails)", &["up"]);
    g.setenv("KITED_PROBE_RC", None);
    g.setup();
    for m in ["netproxy", "box_for_root", "box4magisk"] {
        mkdirs(t.join("modules").join(m));
    }
    write(t.join("modules/box4magisk/disable"), "");
    g.setenv("PIDOF_RUNNING", Some("netproxyd mihomo"));
    g.gcase("check (NetProxy and box running)", &["check"]);
    g.gcase("up (NetProxy running)", &["up"]);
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
    g.gcase("check (foreign TPROXY rules and TProxy routing)", &["check"]);
    g.setup();
    g.ini("EBPF_STEER_MARK", "0x4000000");
    g.gcase("check (steer mark overlaps)", &["check"]);
    g.setup();
    g.ini("EBPF_STEER_MARK", "0");
    g.gcase("check (steer mark 0)", &["check"]);
    g.setup();
    rm(d.join("bin/kited"));
    g.gcase("check (no kited)", &["check"]);
    g.gcase("up (no kited)", &["up"]);
    g.gcase("status (no kited)", &["status"]);
    g.gcase("down (no kited)", &["down"]);
    g.setup();
    g.ini("IPV6_FAKE", "1");
    g.ini("IPV6_TPROXY", "0");
    g.ini("FAKE6_PREFER", "bogus");
    g.ini("FAKE6", "2408:8207::5");
    g.gcase("ignored (fake IPv6 without IPv6, bad FAKE6_PREFER / FAKE6)", &["ignored"]);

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
    // bypass list, FAIL_MODE=closed: stale -> per-uplink guard, healthy -> removed, netchange ->
    // reset
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b com.gone\"");
    g.ini("FAIL_MODE", "closed");
    g.events(&[
        r#"{"event":"stale","lo":true,"message":"wlan0: x","missing":[{"ifname":"wlan0"}],"missing_ifaces":"wlan0 rmnet_data0"}"#,
        r#"{"event":"healthy"}"#,
        r#"{"event":"netchange","from":"a","to":"b"}"#,
    ]);
    g.gq = 16;
    g.gcase("bypass apps, fail closed, stale / healthy / netchange: up", &["up"]);
    g.gq = 6;
    g.gcase("bypass apps, fail closed: status", &["status"]);
    g.gcase("bypass apps, fail closed: down", &["down"]);
    g.setup();
    g.ini("FAIL_MODE", "closed");
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.b\"");
    g.events(&[
        r#"{"event":"stale","lo":false,"message":"lo: gone","missing":[],"missing_ifaces":""}"#,
        r#"{"event":"shared_error","ifname":"ap0","message":"no clsact"}"#,
        r#"{"event":"ready","ifaces":["wlan0"],"missing":[],"pid":1}"#,
    ]);
    g.gup("stale lo, proxy apps, fail closed");
    // IPv6: kited's IPv6 and fake IPv6 active, BLOCK_IPV6=0, bypass and proxy lists
    g.setup();
    g.ini("BLOCK_IPV6", "0");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b\"");
    g.events(&[
        r#"{"event":"feature","name":"fake6","state":"active","message":"tables 1020"}"#,
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
    ]);
    g.gup("IPv6 + fake IPv6 active, bypass apps");
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6_PREFER", "ipv6");
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.a com.b\"");
    g.events(&[
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"fake6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"fake6","state":"inactive","message":"no route"}"#,
        r#"{"event":"feature","name":"v6","state":"inactive","message":""}"#,
        r#"{"event":"feature","name":"v6","state":"off","message":"x"}"#,
    ]);
    g.gup("IPv6 on / off, fake IPv6 documentation prefix, proxy apps");
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6", "fd12:3456::1");
    g.events(&[
        r#"{"event":"feature","name":"v6","state":"failed","message":"verifier rejected kited_lo_ingress6: x"}"#,
        r#"{"event":"feature","name":"fake6","state":"failed","message":"cannot create the dummy link concord6"}"#,
        r#"{"event":"feature","name":"shared6","state":"failed","message":"verifier rejected kited_dn_eth6"}"#,
    ]);
    g.gup("IPv6 / fake IPv6 / hotspot IPv6 rejected");
    g.setup();
    g.ini("IPV6_TPROXY", "0");
    g.ini("IPV6_FAKE", "0");
    g.events(&[
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"fake6","state":"active","message":""}"#,
    ]);
    g.gup("IPv6 events while IPv6 is off");
    // FAKE6_PREFER changed while running: the old address's hook goes
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6_PREFER", "ipv6");
    g.events(&[
        r#"{"event":"feature","name":"fake6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
    ]);
    g.gcase("fake IPv6 switch: up (ipv6)", &["up"]);
    g.ini("FAKE6_PREFER", "ipv4");
    rm(t.join("kited.starts"));
    g.gcase("fake IPv6 switch: up (ipv4)", &["up"]);
    write(d.join("run/v6fake.addr"), "fd99::7\n");
    g.gcase("fake IPv6 switch: down", &["down"]);
    // per-app and hotspot rejected: iptables fallbacks (bypass and proxy lists)
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.events(&[
        r#"{"event":"feature","name":"uid","state":"failed","message":"verifier rejected kited_egress_eth_u"}"#,
        r#"{"event":"feature","name":"shared","state":"failed","message":"verifier rejected kited_dn_eth"}"#,
    ]);
    g.gup("per-app / hotspot rejected, bypass apps");
    g.setup();
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.events(&[
        r#"{"event":"feature","name":"uid","state":"failed","message":"verifier rejected"}"#,
        r#"{"event":"feature","name":"uid","state":"active","message":""}"#,
        r#"{"event":"feature","name":"shared","state":"active","message":""}"#,
    ]);
    g.gup("per-app rejected then active, proxy apps");
    // supervisor: crash after ready (restart), exit 9, give up (exit 4 closed / exit 6 open)
    let starts = t.join("kited.starts");
    g.setup();
    g.setenv("KITED_EXIT_AFTER", Some("1"));
    g.gcase("crash after ready: up", &["up"]);
    wait_for(&starts, 60, "2");
    sleep(0.5);
    g.settle();
    g.gcase("crash after ready: status", &["status"]);
    g.gcase("crash after ready: down", &["down"]);
    g.setup();
    g.setenv("KITED_EXIT_AFTER", Some("9"));
    g.ini("IPV6_TPROXY", "1");
    g.gcase("exit 9: up", &["up"]);
    wait_for(&starts, 40, "2");
    sleep(0.5);
    g.settle();
    g.gcase("exit 9: down", &["down"]);
    g.setup();
    g.setenv("KITED_EXIT_AFTER", Some("4"));
    g.ini("FAIL_MODE", "closed");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a\"");
    g.gcase("give up (exit 4, fail closed): up", &["up"]);
    wait_for(&le, 40, "FAIL_MODE=closed");
    g.settle();
    g.gcase("give up (exit 4, fail closed): status", &["status"]);
    g.gcase("give up (exit 4, fail closed): down", &["down"]);
    g.setup();
    g.setenv("KITED_EXIT_AFTER", Some("6"));
    g.gcase("give up (exit 6, open): up", &["up"]);
    wait_for(&le, 40, "直连");
    g.settle();
    g.gcase("give up (exit 6, open): down", &["down"]);
    g.setenv("KITED_EXIT_AFTER", None);
    // kited refuses at the first start
    g.setup();
    g.setenv("KITED_UP_RC", Some("8"));
    g.gcase("kited conflict (exit 8): up", &["up"]);
    g.setup();
    g.setenv("KITED_UP_RC", Some("6"));
    g.ini("DNS_HIJACK", "1");
    g.gcase("kited no permission (exit 6): up", &["up"]);
    g.setenv("KITED_UP_RC", None);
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
    g.gcase("legacy-down (own FAKE6, hotspot fallback on)", &["legacy-down"]);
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
    write(d.join("run/kited.events"), "{\"event\":\"ready\",\"pid\":7}\n{\"event\":\"healthy\"}\n");
    write(d.join("run/kited.log"), "kited line 1\nkited line 2\n");
    write(d.join("run/ebpf.failclosed"), "wlan0\n");
    write(d.join("run/ebpf.features"), "v6=active\n");
    write(&ign, "一条\n");
    write(d.join("run/dataplane"), "ebpf\n");
    g.gcase("diag", &["diag"]);
    g.gcase("status (state files, no supervisor)", &["status"]);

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
    g.gcase("rules, noise: legacy-down", &["legacy-down"]);
    g.setenv("STUB_NOISE", None);
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.b\"");
    g.ini("PROXY_HOTSPOT", "1");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.setenv("STUB_FAIL", Some("TPROXY --on-port"));
    g.events(&[
        r#"{"event":"feature","name":"uid","state":"failed","message":"verifier rejected"}"#,
        r#"{"event":"feature","name":"shared","state":"failed","message":"no sk_assign"}"#,
        r#"{"event":"feature","name":"fake6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"other","state":"active","message":"m"}"#,
        r#"{"event":"feature","name":"uid","state":"failed","message":"again"}"#,
    ]);
    g.gup("rules: hotspot TPROXY fallback unavailable, repeated features");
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
    g.events(&[
        r#"{"event":"stale","lo":true,"message":"x","missing":[],"missing_ifaces":"wlan0 rmnet_data0"}"#,
        r#"{"event":"stale","lo":true,"message":"x","missing":[],"missing_ifaces":"wlan0 rmnet_data0"}"#,
        r#"{"event":"feature","name":"fake6","state":"active","message":"t"}"#,
        r#"{"event":"healthy"}"#,
        r#"{"event":"healthy"}"#,
        r#"{"event":"feature","name":"v6","state":"inactive","message":""}"#,
        r#"{"event":"feature","name":"v6","state":"inactive","message":""}"#,
    ]);
    g.gq = 16;
    g.gup("rules: gidrun not working, fail closed, IPv6 forced fail-fast");
    g.gq = 6;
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
    g.events(&[r#"{"event":"feature","name":"uid","state":"failed","message":"x"}"#]);
    g.gup("rules: per-app fallback hook fails");
    g.setenv("STUB_FAIL", None);
    g.setup();
    g.ini("BLOCK_IPV6", "0");
    g.ini("IPV6_TPROXY", "0");
    g.ini("PROXY_HOTSPOT", "1");
    g.events(&[
        r#"{"event":"feature","name":"shared","state":"failed","message":"x"}"#,
        r#"{"event":"feature","name":"shared","state":"active","message":""}"#,
    ]);
    g.gup("rules: no IPv6 chain, hotspot fallback on then off");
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
    g.setenv("STUB_NOISE", Some("1"));
    g.gcase("rules, noise: legacy-down (FAKE6 = the old address, several interfaces)", &["legacy-down"]);
    g.setenv("STUB_NOISE", None);

    let gold = repo.join("tests/dataplane/golden.txt");
    let result = g.result.clone();
    golden(
        &mut c,
        &gold,
        &result,
        "calls, output and state match the golden recorded from the old scripts",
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
            && read(src("util.rs")).contains("c.arg(\"ebpf\")"),
        "start / supervisor / panel bring up concordd ebpf",
        "concordd ebpf not called",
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
    c.has(&repo.join(".github/workflows/release.yml"), "files/bin/kited", "release workflow packs bin/kited");
    let kited_src: String = std::fs::read_dir(repo.join("native/kited/src"))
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
    c.has(&calls, "kited up --json", "DATAPLANE=iptables: kited started");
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

    // ---------------------------------------------------------------- ebpf happy path
    g.setup();
    g.ini("DNS_HIJACK", "1");
    g.ini("BLOCK_IPV6", "1");
    g.ini("PROXY_HOTSPOT", "1");
    g.ini("APP_MODE", "proxy");
    let up = g.dp(&["up"]);
    c.check(up, "ebpf: up succeeds", format!("ebpf: up failed: {}", read(&out)));
    for (p, m) in [
        ("kited down --run-dir", "ebpf: anything left from before taken down first"),
        ("kited probe --json", "ebpf: kited probe before up"),
        ("kited up --json", "ebpf: kited up"),
        ("--steer-mark 0x10000000", "ebpf: steer mark from settings"),
        ("--mark 0x2000000 ", "ebpf: core exempt mark = ROUTING_MARK"),
        ("--port 7893 ", "ebpf: tproxy port from settings"),
        ("--table 2026 --rule-pref 7990 --tc-prio 1", "ebpf: table / pref / tc prio from settings"),
        ("--no-default-bypass --bypass-cidr 0.0.0.0/8,.*,223.5.5.5,119.29.29.29,1.12.12.12", "ebpf: bypass = RESERVED4 + DNS_UPSTREAMS"),
        ("iptables -w 64 -t mangle -A CONCORD_EB_OUT -m owner --gid-owner 3005 -j MARK --set-xmark 0x2020000/0x2020000", "ebpf: core gid gets the core mark (second guard)"),
        ("CONCORD_EB_DNS -p udp --dport 53 -j REDIRECT --to-ports 1153", "ebpf: DNS_HIJACK=1 -> nat 53 to DNS_PORT"),
        ("ip6tables -w 64 -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset", "ebpf: BLOCK_IPV6 fail-fast"),
        ("ip6tables -w 64 -A CONCORD_EB_V6 -p udp --dport 53 -j RETURN", "ebpf: IPv6 DNS (udp 53) let through (IPv6-only networks still resolve)"),
        ("ip6tables -w 64 -A CONCORD_EB_V6 -p tcp --dport 53 -j RETURN", "ebpf: IPv6 DNS (tcp 53) let through"),
    ] {
        c.has(&calls, p, m);
    }
    c.not(
        &calls,
        "CONCORD_EB_V6 -d 64:ff9b::/96 -j RETURN",
        "ebpf: NAT64 64:ff9b::/96 not let through direct (rejected, apps fall back to IPv4)",
    );
    c.has(&calls, "kited-env TZ=LCL", "ebpf: kited gets the phone's UTC offset as TZ (local-time log)");
    c.has(
        &calls,
        "kited-down-env TZ=LCL",
        "ebpf: kited down gets the TZ too (its \"stopping pid\" line in local time)",
    );
    c.not(&calls, "kited up --json .*--allow-no-listener", "ebpf: first start requires the core's listener");
    c.has(&calls, "kited up --json .*--stale-exit 30", "ebpf: kited asked to exit 9 when an uplink stays unsteered");
    c.not(&calls, "TPROXY", "ebpf: no TPROXY rules");
    c.check(read(d.join("run/dataplane")).trim() == "ebpf", "ebpf: run/dataplane = ebpf", "ebpf: run/dataplane");
    c.has(
        &calls,
        &format!("kited up --json .*--uid-mode proxy --uid-file {}/run/kited/uids", d.display()),
        "ebpf: APP_MODE=proxy -> kited per-app selection",
    );
    c.has(
        &calls,
        "kited up --json .*--shared-ifaces ap+,swlan+,rndis+,ncm+,bt-pan",
        "ebpf: PROXY_HOTSPOT=1 -> kited takes HOTSPOT_IFACES at ingress",
    );
    c.not(&calls, "kited up --json .*--v6", "ebpf: IPV6_TPROXY=0 -> no kited IPv6");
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
    let sup = read(d.join("run/ebpf.pid")).trim().to_string();
    c.check(proc_alive(&sup), "ebpf: supervisor running", "ebpf: supervisor not running");
    write(&calls, "");
    g.dp(&["down"]);
    c.has(&calls, "kited down --run-dir", "ebpf down: kited down");
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_EB_OUT", "ebpf down: helper chain removed");
    c.has(&calls, "ip6tables -w 64 -t filter -X CONCORD_EB_V6", "ebpf down: IPv6 chain removed");
    sleep(0.3);
    c.check(!sup.is_empty() && !proc_alive(&sup), "ebpf down: supervisor gone", "ebpf down: supervisor still running");
    c.check(!exists(t.join("kited.up.pid")), "ebpf down: kited up process stopped", "ebpf down: kited still up");
    c.check(!exists(d.join("run/dataplane")), "ebpf down: run/dataplane cleared", "ebpf down: run/dataplane left");

    // ---------------------------------------------------------------- IPv6 in eBPF mode
    // IPV6_TPROXY=1: until kited reports its IPv6 active, IPv6 fails fast (never direct); once
    // active the fail-fast chain goes. IPV6_FAKE is kited's (concord6 dummy link, feature
    // "fake6"): the supervisor only adds the fail-fast chain for the fake source while kited
    // reports it active.
    let feats = d.join("run/ebpf.features");
    g.setup();
    g.ini("BLOCK_IPV6", "0");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.events(&[
        r#"{"event":"feature","name":"fake6","state":"active","message":"tables 1020"}"#,
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
    ]);
    g.dp(&["up"]);
    c.has(
        &calls,
        "kited up --json .*--v6 --fake6 fd00:c0c0::1",
        "ebpf: IPV6_TPROXY/IPV6_FAKE -> kited --v6 --fake6 (FAKE6_PREFER=ipv4 default: the ULA)",
    );
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6 -p tcp -j REJECT --reject-with tcp-reset",
        "ebpf: IPV6_TPROXY=1 + BLOCK_IPV6=0 fails IPv6 fast until kited's IPv6 is active",
    );
    c.has(&slog, "IPV6_TPROXY=1 with BLOCK_IPV6=0", "ebpf: forced IPv6 fail-fast logged");
    c.check(wait_for(&slog, 30, "kited takes apps' IPv6"), "v6 active event: handled", "v6 active event not handled");
    c.has(&calls, "ip6tables -w 64 -t filter -X CONCORD_EB_V6", "v6 active: fail-fast chain removed");
    c.check(
        wait_for(&calls, 20, "ip6tables -w 64 -I OUTPUT -s fd00:c0c0::1 -j CONCORD_EB_V6FAKE"),
        "fake6 active: fast-fail chain for the fake source hooked into OUTPUT",
        "fake6 chain not hooked",
    );
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6FAKE -m owner --uid-owner 1029 -j REJECT",
        "IPV6_FAKE chain: clatd's fake-source IPv6 rejected (kited leaves it alone)",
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
    c.not(&calls, "CONCORD_EB_V6FAKE -d 64:ff9b::/96", "IPV6_FAKE chain: NAT64 is steered by kited, not rejected");
    c.has(
        &calls,
        "ip6tables -w 64 -A CONCORD_EB_V6FAKE -p tcp --dport 53 -j REJECT",
        "IPV6_FAKE chain: DNS (not steered) rejected",
    );
    c.not(&calls, "v6fake", "no v6fake.sh, no shell watcher (kited is event driven)");
    c.not(&calls, "disable_ipv6\\|accept_ra", "real interfaces' IPv6 sysctls untouched");
    c.has(&feats, "fake6=active", "fake6 state recorded");
    let v6 = read(d.join("run/ebpf.v6"));
    c.check(v6.trim() == "active", "v6 state recorded", format!("v6 state: {v6}"));
    write(&calls, "");
    g.dp(&["down"]);
    c.has(&calls, "ip6tables -w 64 -t filter -X CONCORD_EB_V6FAKE", "down: IPV6_FAKE chain removed");
    c.has(&calls, "kited down --run-dir", "down: kited down (removes concord6, its address and routes)");

    // FAKE6_PREFER / FAKE6 (r8-fix31): which fake address kited gets; the OUTPUT hook is removed
    // for the address it was added with (run/v6fake.addr), so a change while running leaves
    // nothing behind
    let fake6_up = |g: &mut Dp, prefer: &str, fake6: &str| {
        g.setup();
        g.ini("IPV6_TPROXY", "1");
        g.ini("IPV6_FAKE", "1");
        g.ini("FAKE6_PREFER", prefer);
        g.ini("FAKE6", fake6);
        g.events(&[
            r#"{"event":"feature","name":"fake6","state":"active","message":""}"#,
            r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
        ]);
        g.dp(&["up"]);
    };
    let addr = d.join("run/v6fake.addr");
    fake6_up(&mut g, "ipv6", "\"\"");
    c.has(
        &calls,
        "kited up --json .*--v6 --fake6 2001:db8:c0c0::1",
        "FAKE6_PREFER=ipv6: the documentation address (old behaviour)",
    );
    c.check(
        wait_for(&calls, 20, "-I OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE"),
        "FAKE6_PREFER=ipv6: hook for 2001:db8:c0c0::1",
        "FAKE6_PREFER=ipv6: hook",
    );
    c.check(
        read(&addr).trim() == "2001:db8:c0c0::1",
        "applied fake address recorded in run/v6fake.addr",
        format!("run/v6fake.addr: {}", read(&addr)),
    );
    // the panel switches to ipv4 while running: concordd ebpf up (= down with the recorded
    // address, up anew)
    g.ini("FAKE6_PREFER", "ipv4");
    write(&calls, "");
    rm(&starts); // (the stub sends its events on a first start only)
    g.dp(&["up"]);
    c.has(
        &calls,
        "ip6tables -w 64 -D OUTPUT -s 2001:db8:c0c0::1 -j CONCORD_EB_V6FAKE",
        "switch ipv6 -> ipv4: the old address's hook removed",
    );
    c.has(
        &calls,
        "kited down --run-dir",
        "switch: kited down first (its state removes the old concord6 address and routes)",
    );
    c.has(&calls, "kited up --json .*--fake6 fd00:c0c0::1", "switch: kited up with the new address");
    c.check(
        wait_for(&calls, 20, "-I OUTPUT -s fd00:c0c0::1 -j CONCORD_EB_V6FAKE"),
        "switch: hook for the new address",
        "switch: new hook",
    );
    c.check(
        wait_for(&addr, 20, "fd00:c0c0::1"),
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
    c.has(&slog, "concordd ebpf down: by", "down: who stopped the data plane is logged");
    // a valid own FAKE6 wins; an invalid one is ignored with a warning
    fake6_up(&mut g, "ipv4", "fd12:3456::1");
    c.has(&calls, "kited up --json .*--fake6 fd12:3456::1", "FAKE6 (valid ULA) replaces FAKE6_PREFER");
    g.dp(&["down"]);
    fake6_up(&mut g, "ipv6", "2408:8207::5");
    c.has(
        &calls,
        "kited up --json .*--fake6 2001:db8:c0c0::1",
        "FAKE6 = real global address: ignored, FAKE6_PREFER used",
    );
    c.has(&ign, "FAKE6=2408:8207::5 不能用作假 IPv6 地址", "invalid FAKE6 reported");
    g.dp(&["down"]);
    fake6_up(&mut g, "ipv4", "fe80::1");
    c.has(&calls, "kited up --json .*--fake6 fd00:c0c0::1", "FAKE6 = link-local: ignored");
    g.dp(&["down"]);

    // fake6 failed (no dummy support): reported, no chain, real interfaces untouched
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.events(&[
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"fake6","state":"failed","message":"cannot create the dummy link concord6: Operation not supported (no CONFIG_DUMMY?)"}"#,
    ]);
    g.dp(&["up"]);
    c.check(
        wait_for(&ign, 30, "无 IPv6 网络也走 IPv6"),
        "fake6 failed: reported in ebpf.ignored",
        "fake6 failed not reported",
    );
    c.has(&ign, "CONFIG_DUMMY", "fake6 failed: kited's reason shown");
    c.has(&ign, "没有改动真实网卡", "fake6 failed: says real interfaces are not touched");
    c.not(&calls, "-I OUTPUT -s .* -j CONCORD_EB_V6FAKE", "fake6 failed: no fake-source chain");
    g.dp(&["down"]);

    // kited exits: IPv6 fails fast again, the fake-source chain goes with kited's IPv6
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.setenv("KITED_EXIT_AFTER", Some("1"));
    g.events(&[
        r#"{"event":"feature","name":"fake6","state":"active","message":""}"#,
        r#"{"event":"feature","name":"v6","state":"active","message":""}"#,
    ]);
    g.dp(&["up"]);
    c.check(
        wait_for(&slog, 40, "not taken by kited (kited exited)"),
        "kited exit: IPv6 fail-fast back",
        "kited exit: v6_off not run",
    );
    c.check(
        !exists(t.join("chains/ip6tables.CONCORD_EB_V6FAKE")),
        "kited exit: fake-source chain removed (fail-fast chain covers the gap)",
        "kited exit: fake chain left",
    );
    c.check(
        exists(t.join("chains/ip6tables.CONCORD_EB_V6")),
        "kited exit: fail-fast chain on",
        "kited exit: fail-fast chain missing",
    );
    g.dp(&["down"]);
    g.setenv("KITED_EXIT_AFTER", None);

    // kited's IPv6 rejected by the verifier: reported, fail fast stays, no fake IPv6
    g.setup();
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.events(&[
        r#"{"event":"feature","name":"v6","state":"failed","message":"verifier rejected kited_lo_ingress6: x"}"#,
    ]);
    g.dp(&["up"]);
    c.check(wait_for(&ign, 30, "IPv6 透明代理"), "v6 failed: reported in ebpf.ignored", "v6 failed not reported");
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
    g.events(&[
        r#"{"event":"feature","name":"uid","state":"failed","message":"verifier rejected kited_egress_eth_u"}"#,
        r#"{"event":"feature","name":"shared","state":"failed","message":"verifier rejected kited_dn_eth"}"#,
    ]);
    g.dp(&["up"]);
    c.has(&calls, "kited up --json .*--uid-mode bypass --uid-file", "bypass list -> kited per-app selection");
    let u = read(&uids_f).replace('\n', " ");
    c.check(
        u == "10123 10200 1010200 ",
        "uid file: every package, every user (user 10: 1010200)",
        format!("uid file: '{u}'"),
    );
    c.check(
        wait_for(&calls, 30, "CONCORD_EB_APP -m owner --uid-owner 10123 -j MARK --set-xmark 0x2000000/0x2000000"),
        "uid failed: iptables mark fallback for kept-out apps",
        "uid fallback missing",
    );
    c.check(
        wait_for(&calls, 30, "CONCORD_EB_SHARE -p tcp -j TPROXY --on-port 7893"),
        "shared failed: TPROXY fallback on downstream interfaces",
        "shared fallback missing",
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
    rm(t.join("kited.events.in"));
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

    // a package that is not installed is reported once per start (r8-fix31: it was three times:
    // "up", the supervisor's first kited start, the fail-fast chain); every start logs who asked
    g.setup();
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.a com.gone\"");
    g.ini("BLOCK_IPV6", "1");
    g.ini("DNS_HIJACK", "1");
    run(g.ebpf_cmd(&["up"]).env("CONCORD_CALLER", "test-runner"));
    wait_for(&d.join("run/kited.events"), 30, "\"event\":\"ready\"");
    sleep(0.5);
    let n = count(&slog, "package not found: com.gone");
    c.check(n == 1, "missing package reported once per start", format!("missing package reported {n} times"));
    c.has(
        &slog,
        "concordd ebpf up: by test-runner; parents: ",
        "start logged with its trigger (CONCORD_CALLER) and parent processes",
    );
    let u = read(&uids_f).replace('\n', " ");
    c.check(u == "10123 ", "uid file still written by up", format!("uid file: '{u}'"));
    g.dp(&["down"]);
    c.has(
        &slog,
        "concordd ebpf down: by (not set); parents: [0-9]",
        "no CONCORD_CALLER: parents still name the caller",
    );

    // ---------------------------------------------------------------- supervisor (fix27)
    // a crash after ready is restarted, with --allow-no-listener
    g.setup();
    g.setenv("KITED_EXIT_AFTER", Some("1"));
    g.dp(&["up"]);
    let restarted = wait_for(&starts, 40, "2") && wait_for(&calls, 40, "allow-no-listener");
    c.check(
        restarted,
        "supervisor: crash after ready -> restarted",
        format!("supervisor: not restarted ({})", read(&starts)),
    );
    c.has(&calls, "kited up --json .*--allow-no-listener", "supervisor: restart does not require the core's listener");
    c.has(&slog, "kited exited unexpectedly (status 1", "supervisor: unexpected exit logged");
    g.dp(&["down"]);
    g.setenv("KITED_EXIT_AFTER", None);

    // exit 9 (stale after the rebuild): restarted at once, not counted as a crash
    g.setup();
    g.setenv("KITED_EXIT_AFTER", Some("9"));
    g.dp(&["up"]);
    c.check(wait_for(&starts, 30, "2"), "supervisor: exit 9 -> restarted", "supervisor: exit 9 not restarted");
    c.has(&slog, "kited exited: .*restarting", "supervisor: exit 9 logged");
    c.not(&slog, "exited unexpectedly", "supervisor: exit 9 is not a crash");
    g.dp(&["down"]);
    g.setenv("KITED_EXIT_AFTER", None);

    // unsupported after ready (exit 4): give up, last_error, kited down; FAIL_MODE=closed blocks
    // IPv4
    g.setup();
    g.ini("FAIL_MODE", "closed");
    g.setenv("KITED_EXIT_AFTER", Some("4"));
    g.dp(&["up"]);
    write(&calls, "");
    c.check(
        wait_for(&le, 30, "FAIL_MODE=closed"),
        "give up (exit 4): last_error written",
        format!("give up: last_error {}", read(&le)),
    );
    c.check(wait_for(&calls, 20, "kited down"), "give up: kited down", "give up: kited down not run");
    c.has(
        &calls,
        "iptables -w 64 -A CONCORD_EB_FC -p tcp -j REJECT --reject-with tcp-reset",
        "give up + FAIL_MODE=closed: IPv4 egress rejected",
    );
    c.has(
        &calls,
        "iptables -w 64 -A CONCORD_EB_FC -m owner --gid-owner 3005 -j RETURN",
        "fail-closed guard: the core is exempt",
    );
    c.has(&calls, "iptables -w 64 -I OUTPUT -j CONCORD_EB_FC", "fail-closed guard hooked into OUTPUT");
    write(&calls, "");
    g.dp(&["down"]);
    c.has(&calls, "iptables -w 64 -t filter -X CONCORD_EB_FC", "down: fail-closed guard removed");
    g.setenv("KITED_EXIT_AFTER", None);

    // FAIL_MODE=open (default) give up: no guard
    g.setup();
    g.setenv("KITED_EXIT_AFTER", Some("6"));
    g.dp(&["up"]);
    c.check(
        wait_for(&le, 30, "直连"),
        "give up + FAIL_MODE=open: last_error says direct",
        format!("give up open: {}", read(&le)),
    );
    c.not(&calls, "-A CONCORD_EB_FC", "FAIL_MODE=open: no guard");
    g.dp(&["down"]);
    g.setenv("KITED_EXIT_AFTER", None);

    // events: stale -> last_error + per-uplink guard (closed); healthy -> cleared; netchange ->
    // core reset
    g.setup();
    g.ini("FAIL_MODE", "closed");
    g.events(&[r#"{"event":"stale","lo":true,"message":"rmnet_data0: attach failed","missing":[{"ifname":"rmnet_data0"}],"missing_ifaces":"rmnet_data0"}"#]);
    g.dp(&["up"]);
    c.check(
        wait_for(&le, 30, "rmnet_data0: attach failed"),
        "stale event: reason in last_error",
        format!("stale event: last_error {}", read(&le)),
    );
    c.check(
        wait_for(&calls, 20, "CONCORD_EB_FC -o rmnet_data0 -p tcp -j REJECT"),
        "stale + FAIL_MODE=closed: only the unsteered uplink is blocked",
        "stale: no per-uplink guard",
    );
    c.not(&calls, "CONCORD_EB_FC -p tcp -j REJECT", "stale: other uplinks not blocked");
    g.dp(&["down"]);
    g.setup();
    g.ini("FAIL_MODE", "closed");
    g.events(&[
        r#"{"event":"stale","lo":true,"message":"wlan0: x","missing":[{"ifname":"wlan0"}],"missing_ifaces":"wlan0"}"#,
        r#"{"event":"healthy"}"#,
        r#"{"event":"netchange","from":"table 1026: wlan0#26[10.0.0.2]","to":"table 1030: rmnet_data0#30[10.1.1.1]"}"#,
    ]);
    g.dp(&["up"]);
    c.check(wait_for(&slog, 30, "every uplink steered again"), "healthy event logged", "healthy event not handled");
    sleep(0.3);
    c.check(!exists(&le), "healthy event: our last_error cleared", format!("healthy: last_error left: {}", read(&le)));
    c.has(&calls, "iptables -w 64 -t filter -X CONCORD_EB_FC", "healthy event: guard removed");
    c.check(
        wait_for(&slog, 60, "network changed: core connections closed"),
        "netchange: core connections/DNS reset requested",
        "netchange not handled",
    );
    g.dp(&["down"]);
    // the reset reaches the core's controller (a stand-in here): DELETE /connections, POST
    // /cache/dns/flush, Bearer token from the token file, the answers' codes logged
    g.setup();
    write(d.join("token"), "tok-dp-7\n");
    write(
        t.join("ctl.py"),
        r#"import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def one(self):
        n = int(self.headers.get("Content-Length") or 0); b = self.rfile.read(n).decode() if n else ""
        with open(sys.argv[2], "a") as f: f.write("%s %s auth=%s body=%s\n" % (self.command, self.path, self.headers.get("Authorization"), b))
        self.send_response(204 if self.command == "DELETE" else 200); self.send_header("Content-Length", "0"); self.end_headers()
    do_DELETE = do_POST = do_GET = one
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"#,
    );
    let ctl_log = t.join("ctl.log");
    write(&ctl_log, "");
    let ctls = Bg::spawn(Command::new("python3").arg(t.join("ctl.py")).arg(g.ctlp.to_string()).arg(&ctl_log));
    g.events(&[
        r#"{"event":"netchange","from":"table 1026: wlan0#26[10.0.0.2]","to":"table 1030: rmnet_data0#30[10.1.1.1]"}"#,
    ]);
    sleep(0.5);
    g.dp(&["up"]);
    c.check(
        wait_for(&slog, 60, "network changed: core connections closed (HTTP 204), DNS cache flushed (HTTP 200)"),
        "netchange: the controller's answers logged",
        format!("netchange: {:?}", read(&slog).lines().filter(|l| l.contains("network changed")).collect::<Vec<_>>()),
    );
    c.has(&ctl_log, "DELETE /connections auth=Bearer tok-dp-7 body=$", "netchange: DELETE /connections with the token");
    c.has(
        &ctl_log,
        "POST /cache/dns/flush auth=Bearer tok-dp-7 body=$",
        "netchange: POST /cache/dns/flush with the token, empty body",
    );
    g.dp(&["down"]);
    drop(ctls);
    rm(t.join("kited.events.in"));

    // diag: one paste with the network view
    g.setup();
    g.dp(&["diag"]);
    c.has(&out, "== ip -4 rule", "ebpf diag: ip rules");
    c.has(&out, "== IPv4 default routes", "ebpf diag: default routes");
    c.has(&out, "== settings", "ebpf diag: settings");
    c.has(&out, "kited status stub", "ebpf diag: kited status");
    c.has(&out, "== route to 1.1.1.1", "ebpf diag: current gateway");
    let e = read(src("ebpf.rs"));
    c.check(
        e.contains("\" eth\", \" v4-\"") && e.contains("\"eth\", \"v4-\","),
        "ebpf diag: tc filters of v4-* (464XLAT) listed",
        "diag v4-*",
    );

    // ---------------------------------------------------------------- refusals (never fall back)
    g.setup();
    g.setenv("KITED_PROBE_RC", Some("4"));
    c.check(!g.dp(&["up"]), "probe fail: up refused", "probe fail: up should fail");
    c.not(&calls, "kited up", "probe fail: kited not started");
    c.has(&le, "内核或设备不支持", "probe fail: reason in last_error");
    c.has(&le, "模块拒绝启动", "probe fail: last_error says the module refuses to start");
    c.has(&le, "bpf_sk_assign", "probe fail: kited's failed check in last_error");
    c.not(&le, "steer_mark_unused", "probe fail: passed checks not listed as reasons");
    c.has(&slog, "eBPF data plane refused", "probe fail: logged");
    g.setenv("KITED_PROBE_RC", None);

    g.setup();
    g.setenv("KITED_UP_RC", Some("8"));
    c.check(!g.dp(&["up"]), "kited conflict (exit 8): up refused", "kited conflict: up should fail");
    c.has(&le, "资源冲突", "kited conflict: reason in last_error");
    c.has(&le, "already used by another filter", "kited conflict: kited's message in last_error");
    c.has(&calls, "iptables -w 64 -t mangle -X CONCORD_EB_OUT", "kited conflict: helper rules removed again");
    g.setenv("KITED_UP_RC", None);

    g.setup();
    mkdirs(t.join("modules/netproxy"));
    g.setenv("PIDOF_RUNNING", Some("netproxyd"));
    c.check(!g.dp(&["up"]), "NetProxy running: up refused", "NetProxy running: up should fail");
    c.has(&le, "netproxy", "NetProxy running: named in last_error");
    write(t.join("modules/netproxy/disable"), "");
    c.check(g.dp(&["check"]), "NetProxy disabled: no conflict", format!("NetProxy disabled: {}", read(&out)));
    rm(t.join("modules/netproxy"));
    mkdirs(t.join("modules/box_for_root"));
    g.setenv("PIDOF_RUNNING", Some("mihomo"));
    c.check(!g.dp(&["check"]), "box_for_root running: refused", "box_for_root + mihomo should conflict");
    g.setenv("PIDOF_RUNNING", Some(""));
    c.check(
        g.dp(&["check"]),
        "box_for_root installed but not running: no conflict",
        format!("box idle: {}", read(&out)),
    );

    g.setup();
    write(
        t.join("iptables.S"),
        "-A BOX_EXTERNAL -p tcp -j TPROXY --on-port 9898 --on-ip 0.0.0.0 --tproxy-mark 0x10000000/0xffffffff\n",
    );
    c.check(!g.dp(&["check"]), "foreign TPROXY rule: refused", "foreign TPROXY rule should conflict");
    write(t.join("iptables.S"), "-A CONCORD_TP -p tcp -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000\n");
    c.check(
        g.dp(&["check"]),
        "own TPROXY rule (leftover of the old iptables data plane): no conflict",
        format!("own TPROXY rule: {}", read(&out)),
    );

    g.setup();
    write(t.join("ip4.rules"), "8000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n9000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0\n");
    write(t.join("route.2024"), "local default dev lo scope host\n");
    write(t.join("route.wlan0"), "default via 192.168.1.1 dev wlan0\n");
    c.check(g.dp(&["check"]), "own ip rule + Android rules: no conflict", format!("own ip rule: {}", read(&out)));
    append(t.join("ip4.rules"), "9999:\tfrom all fwmark 0x10000000/0x10000000 lookup 100\n");
    write(t.join("route.100"), "local default dev lo scope host\n");
    c.check(
        !g.dp(&["check"]),
        "foreign TProxy routing (fwmark -> local default dev lo): refused",
        "foreign TProxy routing should conflict",
    );
    c.has(&out, "lookup 100", "foreign TProxy routing: rule shown");

    g.setup();
    g.ini("EBPF_STEER_MARK", "0x4000000");
    c.check(!g.dp(&["check"]), "steer mark overlapping 0x4000000: refused", "overlapping steer mark should be refused");

    g.setup();
    rm(d.join("bin/kited"));
    c.check(!g.dp(&["up"]), "missing kited: up refused", "missing kited: up should fail");
    c.has(&le, "没有 kited", "missing kited: reason in last_error");
    // (panel API: the DATAPLANE no-op is covered by tests/api.rs against concordd)
    c.done();
}
