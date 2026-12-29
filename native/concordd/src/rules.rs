//! The eBPF data plane's helper netfilter rules (were scripts/ebpf-rules.sh, ported unchanged):
//! the core gid mark, DNS hijack, IPv6 fail-fast, fake-IPv6 fail-fast, the per-app / hotspot
//! fallbacks, the FAIL_MODE=closed guard and the clean-up of the removed iptables data plane's
//! leftovers. Everything else is the core's eBPF data plane.
//!
//! Every ip / iptables / ip6tables command, its arguments, its order, whether its stdout / stderr
//! is dropped, the exit status each step looks at, the service.log lines and the state files are
//! those of the shell functions (`tests/dataplane.rs` compares them with a golden recorded from
//! ebpf-rules.sh, including stubs that print on both streams and fail on purpose). A child module
//! of `ebpf`: it reads the settings and paths `Eb` derived, like the shell read the variables
//! ebpf.sh set.
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use super::{shnum, Eb, IP6T, IPT};
use crate::apps;
use crate::settings::{FAKE6_DOC, FAKE6_ULA};
use crate::util::alive;

/// What a command's output does: inherited (or dropped when `Eb` is quiet), `2>/dev/null`, or
/// `> /dev/null 2>&1`.
#[derive(Clone, Copy, PartialEq)]
enum Io {
    Both,
    NoErr,
    Null,
}
use Io::*;

/// The shell's field splitting of an unquoted expansion (default IFS).
fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', '\t', '\n']).filter(|w| !w.is_empty())
}

/// `$(cat FILE 2>/dev/null)`: None when it cannot be read, trailing newlines removed.
fn sub(p: &Path) -> Option<String> {
    let b = fs::read(p).ok()?;
    let mut s = String::from_utf8_lossy(&b).into_owned();
    while s.ends_with('\n') {
        s.pop();
    }
    Some(s)
}

/// `echo "$1" > FILE`
fn echo_to(p: &Path, s: &str) {
    let _ = fs::write(p, format!("{s}\n"));
}

impl Eb {
    // ------------------------------------------------------------------ running commands
    /// one command: the words of `cmd` ("iptables -w 64"), then `args`; true when it exits 0
    fn x(&self, cmd: &str, args: &[&str], io: Io) -> bool {
        let mut w = words(cmd);
        let Some(prog) = w.next() else { return false };
        let _ = std::io::stdout().flush();
        let mut c = Command::new(prog);
        c.args(w).args(args).stdin(Stdio::null());
        let quiet = self.quiet.get();
        if quiet || io == Null {
            c.stdout(Stdio::null());
        }
        if quiet || io != Both {
            c.stderr(Stdio::null());
        }
        c.status().map(|s| s.success()).unwrap_or(false)
    }
    fn ipt(&self, a: &[&str]) -> bool {
        self.x(IPT, a, Both)
    }
    fn ipt_q(&self, a: &[&str]) -> bool {
        self.x(IPT, a, NoErr)
    }
    fn ip6t(&self, a: &[&str]) -> bool {
        self.x(IP6T, a, Both)
    }
    fn ip6t_q(&self, a: &[&str]) -> bool {
        self.x(IP6T, a, NoErr)
    }
    fn ip(&self, a: &[&str]) -> bool {
        self.x("ip", a, Both)
    }
    fn ip_q(&self, a: &[&str]) -> bool {
        self.x("ip", a, NoErr)
    }
    /// `while CMD 2>/dev/null; do :; done`
    fn drain(&self, cmd: &str, a: &[&str]) {
        while self.x(cmd, a, NoErr) {}
    }

    /// app_filter CMD TABLE CHAIN (apps kept out of the proxy RETURN)
    fn app_filter(&self, cmd: &str, table: &str, chain: &str) {
        apps::filter(&self.p, &self.sel, &|a: &[&str]| self.x(cmd, a, Both), table, chain);
    }
    /// app_apply_unproxied CMD TABLE CHAIN "" TARGET...
    fn app_unproxied(&self, cmd: &str, table: &str, chain: &str, target: &[&str]) {
        apps::apply_unproxied(&self.p, &self.sel, &|a: &[&str]| self.x(cmd, a, Both), table, chain, &[], target);
    }

    /// run/gid_ok: "1" when gidrun works (`$(cat "$RUN/gid_ok" 2>/dev/null || echo 0)`)
    fn gid_ok(&self) -> bool {
        sub(&self.run("gid_ok")).unwrap_or_else(|| "0".into()) == "1"
    }
    fn core_gid(&self) -> String {
        self.d("CORE_GID", "3005")
    }
    fn dns_port(&self) -> String {
        self.d("DNS_PORT", "1153")
    }

    // ------------------------------------------------------------------ helper rules
    /// aux_up: the helper rules the core's data plane needs; false when one could not be hooked in.
    pub(super) fn aux_up(&self) -> bool {
        let gid_ok = self.gid_ok();
        let gid = self.core_gid();
        let rm = self.rm();
        let dns_port = self.dns_port();
        // second guard besides the core's SO_MARK: tc cannot see a socket's gid, so the core's
        // gid gets the core routing-mark here and the data plane skips it like any marked packet
        self.ipt_q(&["-t", "mangle", "-N", "CONCORD_EB_OUT"]);
        if gid_ok {
            let crm = format!("{0}/{0}", self.crm());
            if !self.ipt(&[
                "-t",
                "mangle",
                "-A",
                "CONCORD_EB_OUT",
                "-m",
                "owner",
                "--gid-owner",
                &gid,
                "-j",
                "MARK",
                "--set-xmark",
                &crm,
            ]) {
                self.elog("WARN: owner match failed; the core is exempt by its routing-mark only");
            }
        } else {
            self.elog("WARN: gidrun not working; the core is exempt by its routing-mark only");
        }
        if !self.ipt(&["-t", "mangle", "-I", "OUTPUT", "-j", "CONCORD_EB_OUT"]) {
            return false;
        }

        let hotspot = self.d("PROXY_HOTSPOT", "0") == "1";
        if self.d("DNS_HIJACK", "0") == "1" {
            let c = "CONCORD_EB_DNS";
            self.ipt(&["-t", "nat", "-N", c]);
            if gid_ok {
                self.ipt(&["-t", "nat", "-A", c, "-m", "owner", "--gid-owner", &gid, "-j", "RETURN"]);
            }
            self.ipt(&["-t", "nat", "-A", c, "-m", "mark", "--mark", &rm, "-j", "RETURN"]);
            for d in words(&self.dns_upstreams) {
                self.ipt(&["-t", "nat", "-A", c, "-d", d, "-j", "RETURN"]);
            }
            // apps kept out of the proxy keep the system DNS
            self.app_filter(IPT, "nat", c);
            for p in ["udp", "tcp"] {
                self.ipt(&["-t", "nat", "-A", c, "-p", p, "--dport", "53", "-j", "REDIRECT", "--to-ports", &dns_port]);
            }
            if !self.ipt(&["-t", "nat", "-I", "OUTPUT", "-j", c]) {
                return false;
            }
            self.elog(&format!("DNS_HIJACK=1: port 53 -> {dns_port} (iptables nat)"));
            if hotspot {
                // hotspot / USB clients' DNS (the data plane leaves port 53 to this rule)
                let c = "CONCORD_EB_DNS_PRE";
                self.ipt(&["-t", "nat", "-N", c]);
                for i in words(&self.hotspot_ifaces) {
                    for p in ["udp", "tcp"] {
                        self.ipt(&[
                            "-t",
                            "nat",
                            "-A",
                            c,
                            "-i",
                            i,
                            "-p",
                            p,
                            "--dport",
                            "53",
                            "-j",
                            "REDIRECT",
                            "--to-ports",
                            &dns_port,
                        ]);
                    }
                }
                self.ipt(&["-t", "nat", "-I", "PREROUTING", "-j", c]);
            }
        }

        // hotspot clients' IPv6 that is not handed to the core (BLOCK_IPV6)
        if self.d("BLOCK_IPV6", "1") == "1" && hotspot {
            let f = self.run("ebpf.v6fwd");
            let _ = fs::write(&f, "");
            for i in words(&self.hotspot_ifaces) {
                if self.ip6t_q(&["-I", "FORWARD", "-i", i, "-j", "REJECT"]) {
                    if let Ok(mut o) = fs::OpenOptions::new().append(true).create(true).open(&f) {
                        let _ = writeln!(o, "{i}");
                    }
                }
            }
        }
        self.v6ff_set(true)
    }

    /// Fail apps' IPv6 fast (BLOCK_IPV6; also IPV6_TPROXY while the core's IPv6 is not active, so it
    /// never goes direct): on adds the chain, off removes it (the core's IPv6 is active: it takes
    /// apps' IPv6 at tc egress, which runs after this OUTPUT chain).
    fn v6ff_set(&self, on: bool) -> bool {
        if !on {
            self.del_chain(IP6T, "filter", "OUTPUT", "CONCORD_EB_V6");
            return true;
        }
        // With IPV6_TPROXY=1 the user wants apps' IPv6 to go through the core: until the core
        // reports its IPv6 active (or when it cannot be), leaving it alone (BLOCK_IPV6=0) would
        // send it direct, past the selected node. So that case fails IPv6 fast too.
        let mut v6 = self.d("BLOCK_IPV6", "1") == "1";
        if !v6 && self.d("IPV6_TPROXY", "0") == "1" {
            v6 = true;
            self.elog(
                "IPV6_TPROXY=1 with BLOCK_IPV6=0: apps' IPv6 fails fast while the core's IPv6 is not active, never direct",
            );
        }
        if v6 {
            let c = "CONCORD_EB_V6";
            if self.x(IP6T, &["-S", c], Null) {
                return true;
            }
            // fail IPv6 fast so apps fall back to IPv4 through the core
            self.ip6t(&["-N", c]);
            self.ip6t(&["-A", c, "-o", "lo", "-j", "RETURN"]);
            self.ip6t(&["-A", c, "-d", "fe80::/10", "-j", "RETURN"]);
            self.ip6t(&["-A", c, "-d", "ff00::/8", "-j", "RETURN"]);
            self.ip6t(&["-A", c, "-m", "owner", "--uid-owner", "1000-1001", "-j", "RETURN"]);
            self.ip6t(&["-A", c, "-m", "owner", "--uid-owner", "1029", "-j", "RETURN"]);
            // DNS: on IPv6-only networks (or a carrier that only hands out IPv6 resolvers) the
            // system resolver must still reach its server; the answers lead to IPv4 through the
            // core anyway
            self.ip6t(&["-A", c, "-p", "udp", "--dport", "53", "-j", "RETURN"]);
            self.ip6t(&["-A", c, "-p", "tcp", "--dport", "53", "-j", "RETURN"]);
            // NAT64 (64:ff9b::/96, DNS64 answers on 464XLAT networks) is NOT let through: it would
            // go direct past the core. Rejected, apps fall back to IPv4, which the core steers.
            if self.gid_ok() {
                self.ip6t(&["-A", c, "-m", "owner", "--gid-owner", &self.core_gid(), "-j", "RETURN"]);
            }
            self.ip6t(&["-A", c, "-m", "mark", "--mark", &self.rm(), "-j", "RETURN"]);
            // apps kept out of the proxy go direct, IPv6 included
            self.app_filter(IP6T, "filter", c);
            self.ip6t(&["-A", c, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]);
            self.ip6t(&["-A", c, "-p", "udp", "-j", "REJECT"]);
            if !self.ip6t(&["-I", "OUTPUT", "-j", c]) {
                return false;
            }
        }
        true
    }

    // ---------- optional features: what the supervisor does on the features the core reports (GET /ebpf)
    /// IPv6 active in the core: no fail-fast chain.
    fn v6_on(&self) {
        let st = self.run("ebpf.v6");
        if sub(&st).as_deref() == Some("active") {
            return;
        }
        echo_to(&st, "active");
        echo_to(&self.run("v6tproxy"), "1");
        self.v6ff_set(false);
        self.elog("IPv6: the core takes apps' IPv6 (fail-fast chain removed)");
    }

    /// IPv6 not active (anymore) in the core: the fail-fast chain back; `why` for the log.
    pub(super) fn v6_off(&self, why: &str) {
        let st = self.run("ebpf.v6");
        if !st.is_file() && why != "force" {
            echo_to(&st, "inactive");
            return;
        }
        if sub(&st).as_deref() == Some("inactive") {
            return;
        }
        echo_to(&st, "inactive");
        let _ = fs::remove_file(self.run("v6tproxy"));
        self.v6fake_chain(false);
        self.v6ff_set(true);
        self.elog(&format!(
            "IPv6: not taken by the core ({why}); apps' IPv6 handled by the fail-fast chain / BLOCK_IPV6"
        ));
    }

    /// IPV6_FAKE (fast fail only): the core routes apps' IPv6 on networks without IPv6 into its
    /// concord6 dummy link with the fake source and steers it to the core at concord6 egress;
    /// whatever it would not steer dies in the dummy. So that apps fall back to IPv4 at once, what
    /// the core leaves alone is rejected here first (OUTPUT runs before tc): the core, VoLTE/clatd,
    /// apps kept out of the proxy, reserved destinations, DNS. on (re)builds the chain, off
    /// removes it. The OUTPUT hook matches the fake source address: it is removed for the address
    /// it was added with (run/v6fake.addr, written before the hook), the current one and both
    /// built-in ones, so changing FAKE6_PREFER / FAKE6 while running never leaves a stale hook.
    fn v6fake_chain(&self, on: bool) {
        let c = "CONCORD_EB_V6FAKE";
        let addr_f = self.run("v6fake.addr");
        let old = sub(&addr_f).unwrap_or_default();
        let mut addrs: Vec<&str> = words(&old).collect();
        addrs.extend([self.fake6.as_str(), FAKE6_ULA, FAKE6_DOC]);
        for a in addrs {
            self.drain(IP6T, &["-D", "OUTPUT", "-s", a, "-j", c]);
        }
        self.del_chain(IP6T, "filter", "OUTPUT", c);
        let _ = fs::remove_file(&addr_f);
        if !on {
            return;
        }
        let g = self.gid_ok();
        self.ip6t(&["-N", c]);
        self.ip6t(&["-A", c, "-o", "lo", "-j", "RETURN"]);
        if g {
            self.ip6t(&["-A", c, "-m", "owner", "--gid-owner", &self.core_gid(), "-j", "REJECT"]);
        }
        self.ip6t(&["-A", c, "-m", "mark", "--mark", &self.rm(), "-j", "REJECT"]);
        self.ip6t(&["-A", c, "-m", "owner", "--uid-owner", "1000-1001", "-j", "REJECT"]);
        self.ip6t(&["-A", c, "-m", "owner", "--uid-owner", "1029", "-j", "REJECT"]);
        self.app_unproxied(IP6T, "filter", c, &["REJECT"]);
        for r in words(&self.reserved6) {
            if r != "64:ff9b::/96" {
                self.ip6t(&["-A", c, "-d", r, "-j", "REJECT"]);
            }
        }
        self.ip6t(&["-A", c, "-p", "udp", "--dport", "53", "-j", "REJECT"]);
        self.ip6t(&["-A", c, "-p", "tcp", "--dport", "53", "-j", "REJECT", "--reject-with", "tcp-reset"]);
        echo_to(&addr_f, &self.fake6);
        self.ip6t(&["-I", "OUTPUT", "-s", &self.fake6, "-j", c]);
    }

    /// Per-app selection rejected by the kernel: the apps kept out of the proxy get the core's
    /// mark in mangle OUTPUT, which the data plane skips. (Weaker than the data plane's own uid match: a vendor rule
    /// rewriting skb->mark before tc egress, seen on rmnet, would undo it.)
    fn app_fallback(&self, on: bool) {
        let c = "CONCORD_EB_APP";
        self.del_chain(IPT, "mangle", "OUTPUT", c);
        if !on {
            return;
        }
        self.ipt(&["-t", "mangle", "-N", c]);
        self.app_unproxied(IPT, "mangle", c, &["MARK", "--set-xmark", &self.rm()]);
        if self.ipt(&["-t", "mangle", "-I", "OUTPUT", "-j", c]) {
            self.elog("per-app selection: iptables fallback on (mangle CONCORD_EB_APP)");
        }
    }

    /// Hotspot / USB tethering rejected by the kernel: TPROXY on the downstream interfaces only
    /// (the phone's own traffic stays with the core). false when the kernel has no TPROXY.
    fn share_fallback(&self, on: bool) -> bool {
        let c = "CONCORD_EB_SHARE";
        let m = format!("{0}/{0}", self.tproxy_mark);
        let (table, pref) = (self.route_table.as_str(), self.rule_pref.as_str());
        let share = self.run("ebpf.share");
        if share.is_file() {
            for i in words(&self.hotspot_ifaces) {
                self.drain(IPT, &["-t", "mangle", "-D", "PREROUTING", "-i", i, "-j", c]);
            }
            self.ipt_q(&["-t", "mangle", "-F", c]);
            self.ipt_q(&["-t", "mangle", "-X", c]);
            // (ROUTE_TABLE / RULE_PREF: only ever ours; the removed iptables data plane used them)
            self.drain("ip", &["rule", "del", "fwmark", &m, "table", table, "pref", pref]);
            self.ip_q(&["route", "flush", "table", table]);
            let _ = fs::remove_file(&share);
        }
        if !on {
            return true;
        }
        self.ipt(&["-t", "mangle", "-N", c]);
        for r in words(&self.reserved4) {
            self.ipt(&["-t", "mangle", "-A", c, "-d", r, "-j", "RETURN"]);
        }
        self.ipt(&["-t", "mangle", "-A", c, "-p", "udp", "--dport", "53", "-j", "RETURN"]);
        self.ipt(&["-t", "mangle", "-A", c, "-p", "tcp", "--dport", "53", "-j", "RETURN"]);
        let tp = |p: &str| {
            self.ipt(&[
                "-t",
                "mangle",
                "-A",
                c,
                "-p",
                p,
                "-j",
                "TPROXY",
                "--on-port",
                &self.tproxy_port,
                "--tproxy-mark",
                &m,
            ])
        };
        if !tp("tcp") {
            self.elog("WARN: hotspot fallback: TPROXY not supported by this kernel; hotspot clients go direct");
            self.ipt(&["-t", "mangle", "-F", c]);
            self.ipt(&["-t", "mangle", "-X", c]);
            return false;
        }
        tp("udp");
        echo_to(&share, "1");
        self.ip(&["rule", "add", "fwmark", &m, "table", table, "pref", pref]);
        self.ip(&["route", "add", "local", "default", "dev", "lo", "table", table]);
        for i in words(&self.hotspot_ifaces) {
            self.ipt(&["-t", "mangle", "-I", "PREROUTING", "-i", i, "-j", c]);
        }
        self.elog("hotspot/USB tethering: iptables TPROXY fallback on (mangle CONCORD_EB_SHARE)");
        true
    }

    /// a feature the core reports: name, state (active|inactive|failed|off), message
    pub(super) fn on_feature(&self, n: &str, st: &str, msg: &str) {
        let featf = self.run("ebpf.features");
        let mut t = String::new();
        if let Ok(b) = fs::read(&featf) {
            let pre = format!("{n}=");
            for l in String::from_utf8_lossy(&b).split_terminator('\n') {
                if !l.starts_with(&pre) {
                    t.push_str(l);
                    t.push('\n');
                }
            }
        }
        let opt = |sep: &str| if msg.is_empty() { String::new() } else { format!("{sep}{msg}") };
        t.push_str(&format!("{n}={st}{}\n", opt(": ")));
        let tmp = self.run("ebpf.features.tmp");
        if fs::write(&tmp, t).is_ok() {
            let _ = fs::rename(&tmp, &featf);
        }
        let failed = st == "failed";
        match n {
            "uid" => {
                if failed {
                    self.ign_add(&format!(
                        "应用分流：内核拒绝了 eBPF 程序（{msg}），已改用 iptables 标记兜底（rmnet 上可能不可靠）"
                    ));
                    self.app_fallback(true);
                } else {
                    self.app_fallback(false);
                }
            }
            "shared" => {
                if failed {
                    if self.share_fallback(true) {
                        self.ign_add(&format!(
                            "代理热点 / USB 共享：内核拒绝了 eBPF 程序（{msg}），已改用 iptables TPROXY 兜底"
                        ));
                    } else {
                        self.ign_add(&format!(
                            "代理热点 / USB 共享：内核拒绝了 eBPF 程序（{msg}），iptables TPROXY 也不可用：共享设备直连"
                        ));
                    }
                } else {
                    self.share_fallback(false);
                }
            }
            "shared6" => {
                if failed {
                    self.ign_add(&format!(
                        "热点设备的 IPv6：内核拒绝了 eBPF 程序（{msg}），按 BLOCK_IPV6 处理（拒绝或直连）"
                    ));
                }
            }
            "v6" => {
                if self.d("IPV6_TPROXY", "0") != "1" {
                    return;
                }
                match st {
                    "active" => self.v6_on(),
                    "failed" => {
                        self.ign_add(&format!(
                            "IPv6 透明代理：内核拒绝了 eBPF 程序（{msg}），应用的 IPv6 一律快速拒绝（改走 IPv4 代理，不会直连）"
                        ));
                        if self.d("IPV6_FAKE", "0") == "1" {
                            self.ign_add("无 IPv6 网络也走 IPv6：IPv6 透明代理没有生效，未启用");
                        }
                        self.v6_off(msg);
                    }
                    _ => self.v6_off(if msg.is_empty() { st } else { msg }),
                }
            }
            "fake6" => {
                if self.d("IPV6_FAKE", "0") != "1" {
                    return;
                }
                match st {
                    "active" => {
                        self.v6fake_chain(true);
                        self.elog(&format!(
                            "fake IPv6 for networks without IPv6: on (the core's concord6 dummy link{})",
                            opt("; ")
                        ));
                    }
                    "failed" => {
                        self.v6fake_chain(false);
                        self.ign_add(&format!("无 IPv6 网络也走 IPv6：{msg}，未启用（IPv6 不伪造，没有改动真实网卡）"));
                    }
                    _ => {
                        self.v6fake_chain(false);
                        self.elog(&format!("fake IPv6: not active ({})", if msg.is_empty() { st } else { msg }));
                    }
                }
            }
            _ => {}
        }
    }

    /// del_chain CMD TABLE PARENT CHAIN: unhook (every copy), flush, delete
    fn del_chain(&self, cmd: &str, table: &str, parent: &str, chain: &str) {
        self.drain(cmd, &["-t", table, "-D", parent, "-j", chain]);
        self.x(cmd, &["-t", table, "-F", chain], NoErr);
        self.x(cmd, &["-t", table, "-X", chain], NoErr);
    }

    /// aux_down: every helper rule and its state files (`with_fc`: the FAIL_MODE=closed guard
    /// too, as "down" does)
    pub(super) fn aux_down(&self, with_fc: bool) {
        self.del_chain(IPT, "mangle", "OUTPUT", "CONCORD_EB_OUT");
        self.del_chain(IPT, "nat", "OUTPUT", "CONCORD_EB_DNS");
        self.del_chain(IPT, "nat", "PREROUTING", "CONCORD_EB_DNS_PRE");
        self.del_chain(IP6T, "filter", "OUTPUT", "CONCORD_EB_V6");
        self.v6fake_chain(false);
        let fwd = self.run("ebpf.v6fwd");
        for i in words(&sub(&fwd).unwrap_or_default()) {
            self.ip6t_q(&["-D", "FORWARD", "-i", i, "-j", "REJECT"]);
        }
        self.app_fallback(false);
        self.share_fallback(false);
        for f in [fwd, self.run("ebpf.v6"), self.run("ebpf.features"), self.run("v6tproxy")] {
            let _ = fs::remove_file(f);
        }
        if with_fc {
            self.del_chain(IPT, "filter", "OUTPUT", "CONCORD_EB_FC");
            // a guard left half built (fc_set renames it when it is hooked in)
            self.del_chain(IPT, "filter", "OUTPUT", "CONCORD_EB_FC_NEW");
        }
    }

    // ---------- leftovers of versions <= r8-fix28 (iptables data plane, v6fake.sh)
    /// Runs once after an upgrade (customize.sh writes run/legacy_iptables.pending; also
    /// `service rules down` runs it): the old tproxy.sh chains, its fwmark rule / local route
    /// (table ROUTE_TABLE, pref RULE_PREF and +1), and what the old v6fake.sh did: its watcher is
    /// killed with SIGKILL (its TERM trap would run its clean-up up to 5 s later, after kited may
    /// have set up fake IPv6 again), its fake address and routes on real interfaces are removed,
    /// and disable_ipv6 / accept_ra values it changed are put back while the interface still has
    /// them (accept_ra 0 + disable_ipv6 0, as v6fake.sh left it).
    pub(super) fn legacy_down(&self) {
        let m = format!("{0}/{0}", self.tproxy_mark);
        let (table, pref) = (self.route_table.as_str(), self.rule_pref.as_str());
        self.del_chain(IPT, "mangle", "PREROUTING", "CONCORD_PRE");
        self.del_chain(IPT, "mangle", "OUTPUT", "CONCORD_OUT");
        self.ipt_q(&["-t", "mangle", "-F", "CONCORD_TP"]);
        self.ipt_q(&["-t", "mangle", "-X", "CONCORD_TP"]);
        for p in ["tcp", "udp"] {
            let a = ["-t", "mangle", "-D", "PREROUTING", "-p", p, "-m", "socket", "--transparent", "-j"];
            self.drain(IPT, &[&a[..], &["CONCORD_DIVERT"]].concat());
            self.drain(IP6T, &[&a[..], &["CONCORD6_DIVERT"]].concat());
        }
        self.ipt_q(&["-t", "mangle", "-F", "CONCORD_DIVERT"]);
        self.ipt_q(&["-t", "mangle", "-X", "CONCORD_DIVERT"]);
        self.del_chain(IPT, "nat", "OUTPUT", "CONCORD_DNS_OUT");
        self.del_chain(IPT, "nat", "PREROUTING", "CONCORD_DNS_PRE");
        self.del_chain(IP6T, "filter", "OUTPUT", "CONCORD_V6");
        self.del_chain(IP6T, "filter", "OUTPUT", "CONCORD_V6FAKE");
        self.del_chain(IP6T, "mangle", "PREROUTING", "CONCORD6_PRE");
        self.del_chain(IP6T, "mangle", "OUTPUT", "CONCORD6_OUT");
        for ch in ["CONCORD6_TP", "CONCORD6_DIVERT"] {
            self.ip6t_q(&["-t", "mangle", "-F", ch]);
            self.ip6t_q(&["-t", "mangle", "-X", ch]);
        }
        for i in words(&sub(&self.run("v6fwd")).unwrap_or_default()) {
            self.ip6t_q(&["-D", "FORWARD", "-i", i, "-j", "REJECT"]);
        }
        // the old rule / local route (only when the hotspot TPROXY fallback is not using them)
        if !self.run("ebpf.share").is_file() {
            let pref1 = (shnum(pref) + 1).to_string();
            self.drain("ip", &["rule", "del", "fwmark", &m, "table", table, "pref", pref]);
            self.drain("ip", &["-6", "rule", "del", "fwmark", &m, "table", table, "pref", pref]);
            self.drain("ip", &["-6", "rule", "del", "fwmark", "0x4000000/0x4000000", "table", table, "pref", &pref1]);
            self.ip_q(&["route", "flush", "table", table]);
            self.ip_q(&["-6", "route", "flush", "table", table]);
        }
        // old v6fake.sh: watcher, fake address/routes on real interfaces, sysctls it changed
        if let Some(w) = alive(&self.run("v6fake.pid"), "v6fake") {
            unsafe { libc::kill(w as i32, libc::SIGKILL) };
        }
        // (its address was 2001:db8:c0c0::1 unless FAKE6 was set by hand)
        let mut old6 = FAKE6_DOC.to_string();
        if !self.fake6_raw.is_empty() && self.fake6_raw != FAKE6_DOC {
            old6 = format!("{old6} {}", self.fake6_raw);
        }
        let old6: Vec<&str> = words(&old6).collect();
        let mut ifs: Vec<String> =
            words(&sub(&self.run("v6fake.ifaces")).unwrap_or_default()).map(String::from).collect();
        ifs.extend(self.old_fake6_ifaces(&old6));
        for i in ifs.iter().filter(|i| *i != "concord6") {
            for a in &old6 {
                self.ip_q(&["-6", "route", "del", "default", "dev", i, "table", i, "src", a]);
            }
            self.drain("ip", &["-6", "route", "del", "default", "dev", i, "table", i, "metric", "4096"]);
            for a in &old6 {
                self.ip_q(&["-6", "addr", "del", &format!("{a}/128"), "dev", i]);
            }
        }
        let mut en: Vec<_> = fs::read_dir(&self.p.run)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_prefix("v6fake.en.")).map(String::from))
            .collect();
        en.sort();
        for i in en {
            let f = self.run(&format!("v6fake.en.{i}"));
            if !f.is_file() {
                continue;
            }
            let ra = sub(&f).unwrap_or_default();
            let c = Path::new("/proc/sys/net/ipv6/conf").join(&i);
            if c.is_dir()
                && sub(&c.join("accept_ra")).as_deref() == Some("0")
                && sub(&c.join("disable_ipv6")).as_deref() == Some("0")
            {
                let _ = fs::write(c.join("disable_ipv6"), "1\n");
                if ra.starts_with(|ch: char| ch.is_ascii_digit()) {
                    let _ = fs::write(c.join("accept_ra"), format!("{ra}\n"));
                }
                self.elog(&format!(
                    "upgrade: restored {i} disable_ipv6=1 accept_ra={} (changed by the old v6fake.sh)",
                    if ra.is_empty() { "?" } else { &ra }
                ));
            }
            let _ = fs::remove_file(&f);
        }
        for f in ["v6fake.pid", "v6fake.ifaces", "v6fake.lastwarn", "v6fwd", "legacy_iptables.pending"] {
            let _ = fs::remove_file(self.run(f));
        }
        self.elog("upgrade: leftovers of the removed iptables data plane / v6fake.sh cleaned up");
    }

    /// `ip -o -6 addr 2>/dev/null | awk '$4 in OLD/128 {print $2}' | sort -u`: the interfaces that
    /// still carry one of the old fake addresses
    fn old_fake6_ifaces(&self, old6: &[&str]) -> Vec<String> {
        let _ = std::io::stdout().flush();
        let out = Command::new("ip")
            .args(["-o", "-6", "addr"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map(|o| o.stdout)
            .unwrap_or_default();
        let want: Vec<String> = old6.iter().map(|a| format!("{a}/128")).collect();
        let mut v: Vec<String> = String::from_utf8_lossy(&out)
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
                (f.len() > 3 && want.iter().any(|w| w == f[3])).then(|| f[1].to_string())
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }

    // ---------- FAIL_MODE=closed guard
    /// While the core's data plane cannot steer (restarting, given up, or an uplink without its filter), IPv4
    /// that it would have taken is rejected instead of leaking direct. `to` = "all" or the
    /// uplinks to block, "" = remove the guard. Only with FAIL_MODE=closed; FAIL_MODE=open keeps
    /// the direct fallback.
    pub(super) fn fc_set(&self, to: &str) {
        if self.d("FAIL_MODE", "open") != "closed" {
            return;
        }
        let fcf = self.run("ebpf.failclosed");
        if sub(&fcf).unwrap_or_default() == to {
            return;
        }
        let c = "CONCORD_EB_FC";
        if to.is_empty() {
            self.del_chain(IPT, "filter", "OUTPUT", c);
            let _ = fs::remove_file(&fcf);
            self.elog("FAIL_MODE=closed: guard removed (the core is steering)");
            return;
        }
        // the new guard is built beside the old one and hooked in before the old one goes, so a
        // change of what is blocked (all -> one uplink, one uplink -> all) leaves no moment
        // without a guard; then it takes the usual name back
        let n = "CONCORD_EB_FC_NEW";
        self.del_chain(IPT, "filter", "OUTPUT", n);
        let g = self.gid_ok();
        self.ipt_q(&["-N", n]);
        self.ipt(&["-A", n, "-o", "lo", "-j", "RETURN"]);
        if g {
            self.ipt(&["-A", n, "-m", "owner", "--gid-owner", &self.core_gid(), "-j", "RETURN"]);
        }
        self.ipt(&["-A", n, "-m", "mark", "--mark", &self.rm(), "-j", "RETURN"]);
        // apps kept out of the proxy were never steered: they stay direct
        self.app_filter(IPT, "filter", n);
        for d in words(&self.reserved4).chain(words(&self.dns_upstreams)) {
            self.ipt(&["-A", n, "-d", d, "-j", "RETURN"]);
        }
        self.ipt(&["-A", n, "-p", "udp", "--dport", "53", "-j", "RETURN"]);
        self.ipt(&["-A", n, "-p", "tcp", "--dport", "53", "-j", "RETURN"]);
        if to == "all" {
            self.ipt(&["-A", n, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]);
            self.ipt(&["-A", n, "-p", "udp", "-j", "REJECT"]);
        } else {
            for i in words(to) {
                self.ipt(&["-A", n, "-o", i, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]);
                self.ipt(&["-A", n, "-o", i, "-p", "udp", "-j", "REJECT"]);
            }
        }
        let hooked = self.ipt(&["-I", "OUTPUT", "-j", n]);
        self.del_chain(IPT, "filter", "OUTPUT", c);
        let _ = fs::remove_file(&fcf);
        if hooked && self.ipt(&["-E", n, c]) {
            echo_to(&fcf, to);
        }
        self.elog(&format!("FAIL_MODE=closed: IPv4 to {to} blocked until the core steers it (nothing goes direct)"));
    }
}
