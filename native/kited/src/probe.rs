//! `kited status` and `kited probe`.
//! (split out of main.rs in r8-fix30; moved unchanged)
use super::*;

pub(crate) fn status(o: &Opts) -> i32 {
    let st = State::load(&o.run_dir);
    let running = st.as_ref().is_some_and(|s| sys::pid_is_kited(s.pid));
    let port = st.as_ref().map(|s| s.port).unwrap_or(o.port);
    let (tcp_l, udp_l) = sys::listening(port);
    let listener6 = sys::listening6(port);
    let pin_dir = st.as_ref().map(|s| PathBuf::from(&s.pin_dir)).unwrap_or_else(|| o.pin_dir.clone());
    let counters = if running { steer::read_stats(&pin_dir) } else { Err("not running".into()) };
    let rule = st.as_ref().and_then(|s| {
        Nl::open().ok()?.rules4().ok().map(|rs| rs.iter().any(|r| r.table == s.table && r.fwmark == s.steer_mark))
    });
    // Network view right now, to compare with what kited attached (network-switch problems):
    // which uplinks kited should steer (every interface with an IPv4 default route), which one is
    // Android's default network, per attached uplink whether the interface still has that ifindex
    // and our filter is really on its egress, and every wanted uplink (and lo) without a filter.
    let mut net = serde_json::Value::Null;
    let mut uplink_check = Vec::<serde_json::Value>::new();
    let mut missing = Vec::<serde_json::Value>::new();
    let mut lo_present: Option<bool> = None;
    let mut shared_check = Vec::<serde_json::Value>::new();
    if let Ok(mut n) = Nl::open() {
        if let (Ok(l), Ok(r), Ok(ru)) = (n.links(), n.routes4(), n.rules4()) {
            let mode = st.as_ref().map(|s| IfaceMode::parse(&s.ifaces_mode)).unwrap_or(IfaceMode::Auto);
            let dn: Vec<String> = st
                .as_ref()
                .filter(|_| running)
                .map(|s| sys::pick_downstream(&s.shared_patterns, &l, &sys::default_ifaces(&l, &r, &ru)))
                .unwrap_or_default();
            let mut want = sys::pick_uplinks(&mode, &l, &r, &ru, &dn);
            if st.as_ref().filter(|_| running).is_some_and(|s| s.fake6.is_some())
                && l.iter().any(|x| x.name == FAKE6_IFNAME)
            {
                want.push(FAKE6_IFNAME.to_string());
            }
            let rule = sys::android_default_rule(&ru, &r);
            net = json!({
                "default_rule_pref": rule.map(|x| x.1),
                "default_table": rule.map(|x| x.0),
                "default_ifaces": sys::default_ifaces(&l, &r, &ru),
                "want_ifaces": want.iter().map(|w| json!({
                    "ifname": w, "ifindex": l.iter().find(|x| &x.name == w).map(|x| x.index),
                })).collect::<Vec<_>>(),
            });
            if let Some(s) = st.as_ref().filter(|_| running) {
                // either lo program (the IPv6 one when the IPv6 feature is ready)
                lo_present = [kited_common::PROG_LO_INGRESS, kited_common::PROG_LO_INGRESS6]
                    .iter()
                    .map(|p| steer::present(s.lo_ifindex, aya::programs::tc::TcAttachType::Ingress, p))
                    .reduce(|a, b| match (a, b) {
                        (Some(x), Some(y)) => Some(x || y),
                        _ => None,
                    })
                    .flatten();
                for a in &s.shared {
                    let now = l.iter().find(|x| x.name == a.ifname);
                    let present =
                        now.and_then(|x| steer::present(x.index, aya::programs::tc::TcAttachType::Ingress, &a.prog));
                    shared_check.push(json!({
                        "ifname": a.ifname, "prog": a.prog, "attached_ifindex": a.ifindex,
                        "ifindex_now": now.map(|x| x.index), "filter_present": present,
                        "ok": now.is_some_and(|x| x.index == a.ifindex) && present == Some(true),
                    }));
                }
                for w in want.iter().filter(|w| !s.attached.iter().any(|a| &a.ifname == *w)) {
                    let rec = s.missing.iter().find(|m| &m.ifname == w);
                    missing.push(json!({
                        "ifname": w,
                        "since_unix": rec.map(|m| m.since_unix),
                        "conflict": rec.map(|m| m.conflict),
                        "error": rec.map(|m| m.error.clone()),
                    }));
                }
            }
            if let Some(s) = st.as_ref().filter(|_| running) {
                for a in &s.attached {
                    let now = l.iter().find(|x| x.name == a.ifname);
                    let prog = a.egress_prog();
                    let present =
                        now.and_then(|x| steer::present(x.index, aya::programs::tc::TcAttachType::Egress, &prog));
                    uplink_check.push(json!({
                        "ifname": a.ifname,
                        "attached_ifindex": a.ifindex,
                        "ifindex_now": now.map(|x| x.index),
                        "filter_present": present,
                        "wanted": want.contains(&a.ifname),
                        "ok": now.is_some_and(|x| x.index == a.ifindex) && present == Some(true) && want.contains(&a.ifname),
                    }));
                }
            }
        }
    }
    let sysctls: serde_json::Map<String, serde_json::Value> =
        [sys::SYSCTL_LO_ACCEPT_LOCAL, sys::SYSCTL_LO_RP_FILTER, sys::SYSCTL_ALL_RP_FILTER]
            .iter()
            .map(|p| (p.trim_start_matches("/proc/sys/net/ipv4/").to_string(), json!(sys::read_sysctl(p))))
            .collect();
    let v = json!({
        "version": VERSION,
        "running": running,
        "pid": st.as_ref().filter(|_| running).map(|s| s.pid),
        "started_unix": st.as_ref().filter(|_| running).map(|s| s.started_unix),
        "stale_state": st.is_some() && !running,
        "ifaces": st.as_ref().filter(|_| running).map(|s| s.attached.clone()).unwrap_or_default(),
        "listener": {"port": port, "tcp": tcp_l, "udp": udp_l},
        "rule_present": rule,
        "network": net,
        "uplink_check": uplink_check,
        "missing": missing,
        "lo_filter_present": lo_present,
        "healthy": running && missing.is_empty() && lo_present != Some(false)
            && uplink_check.iter().all(|c| c["ok"].as_bool() == Some(true)),
        "default_network": st.as_ref().filter(|_| running).map(|s| s.default_network.clone()),
        "features": st.as_ref().filter(|_| running).map(|s| s.features.clone()),
        "shared": shared_check,
        "shared_missing": st.as_ref().filter(|_| running).map(|s| s.shared_missing.clone()).unwrap_or_default(),
        "uid_count": st.as_ref().filter(|_| running).map(|s| s.uid_count),
        "fake6": st.as_ref().filter(|_| running).and_then(|s| s.fake6.clone()),
        "listener6": {"tcp": listener6.0, "udp": listener6.1},
        "sysctls": sysctls,
        "counters": counters.as_ref().ok(),
        "counters_error": counters.as_ref().err(),
        "config": st.as_ref().map(|s| json!({
            "proxy": format!("{}:{}", s.proxy_ip, s.port),
            "core_mark": format!("{:#x}", s.core_mark),
            "steer_mark": format!("{:#x}", s.steer_mark),
            "table": s.table, "rule_pref": s.rule_pref, "ifaces_mode": s.ifaces_mode,
            "tcp": s.tcp, "udp": s.udp, "skip_dns": s.skip_dns, "bypass": s.bypass,
        })),
    });
    if o.json {
        println!("{v}");
    } else {
        println!("kited-ebpf {VERSION}: {}", if running { "RUNNING" } else { "not running" });
        if let Some(s) = st.as_ref().filter(|_| running) {
            println!(
                "  pid {}  proxy {}:{}  core-mark {:#x}  steer-mark {:#x}  table {}",
                s.pid, s.proxy_ip, s.port, s.core_mark, s.steer_mark, s.table
            );
            let ifs: Vec<String> = s
                .attached
                .iter()
                .map(|a| format!("{} ({:?}, prio {}, {})", a.ifname, a.kind, a.prio, a.egress_prog()))
                .collect();
            println!("  uplinks: {}", if ifs.is_empty() { "none".into() } else { ifs.join(", ") });
            for (k, v) in &s.features {
                let name = match k.as_str() {
                    "uid" => "per-app selection",
                    "v6" => "IPv6",
                    "shared" => "hotspot/USB tethering",
                    "shared6" => "hotspot clients' IPv6",
                    "fake6" => "fake IPv6",
                    _ => k,
                };
                println!("  feature {name}: {v}");
            }
            if let Some(f) = &s.fake6 {
                println!(
                    "  fake IPv6: {}#{} {} default route in table(s) {:?} (metric {})",
                    f.ifname, f.ifindex, f.addr, f.tables, f.metric
                );
            }
            if s.features.get("uid").is_some_and(|v| v == "active") {
                println!("  per-app uids: {}", s.uid_count);
            }
            if !s.shared_patterns.is_empty() {
                let d: Vec<String> = shared_check
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}){}",
                            c["ifname"].as_str().unwrap_or("?"),
                            c["prog"].as_str().unwrap_or("?"),
                            if c["ok"].as_bool() == Some(true) { "" } else { "  <-- STALE" }
                        )
                    })
                    .collect();
                println!(
                    "  hotspot/USB interfaces ({}): {}",
                    s.shared_patterns.join(" "),
                    if d.is_empty() { "none up".into() } else { d.join(", ") }
                );
                for m in &s.shared_missing {
                    println!("  downstream {}: wanted but NOT attached ({})  <-- STALE", m.ifname, m.error);
                }
            }
            println!("  ip rule present: {}", rule.map(|b| b.to_string()).unwrap_or("?".into()));
            if lo_present == Some(false) {
                println!("  lo ingress filter: MISSING (steered packets cannot reach the core)  <-- STALE");
            }
            for m in &missing {
                println!(
                    "  uplink {}: wanted but NOT attached{}  <-- STALE",
                    m["ifname"].as_str().unwrap_or("?"),
                    match m["error"].as_str() {
                        Some(e) => format!(
                            " ({}{e}; since {})",
                            if m["conflict"].as_bool() == Some(true) { "conflict: " } else { "" },
                            m["since_unix"]
                        ),
                        None => " (not tried yet)".into(),
                    }
                );
            }
            for c in &uplink_check {
                println!(
                    "  uplink {}: attached ifindex {} / now {} / filter on egress {} / wanted {}{}",
                    c["ifname"].as_str().unwrap_or("?"),
                    c["attached_ifindex"],
                    c["ifindex_now"],
                    c["filter_present"],
                    c["wanted"],
                    if c["ok"].as_bool() == Some(true) { "" } else { "  <-- STALE" }
                );
            }
            println!(
                "  default network (kited): {}",
                if s.default_network.is_empty() { "none" } else { &s.default_network }
            );
            println!("  network now: {net}");
            println!("  sysctls: {}", serde_json::Value::Object(sysctls.clone()));
        } else if st.is_some() {
            println!("  stale state file from a crashed run: run 'kited-ebpf down'");
        }
        println!("  listener on {port}: tcp={tcp_l} udp={udp_l} (IPv6: tcp={} udp={})", listener6.0, listener6.1);
        match &counters {
            Ok(c) => {
                for (k, v) in c {
                    println!("  {k:<22} {v}");
                }
            }
            Err(e) if running => println!("  counters unavailable: {e}"),
            Err(_) => {}
        }
    }
    if running {
        exit::OK
    } else {
        exit::NOT_RUNNING
    }
}

pub(crate) fn probe(o: &Opts) -> i32 {
    let mut checks: Vec<serde_json::Value> = Vec::new();
    let mut fatal = None::<i32>;
    let mut add = |name: &str, ok: bool, critical: bool, detail: String, code: i32| {
        checks.push(json!({"name": name, "ok": ok, "critical": critical, "detail": detail}));
        if critical && !ok && fatal.is_none() {
            fatal = Some(code);
        }
    };
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut uts) };
    let rel = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy().into_owned();
    let mach = unsafe { std::ffi::CStr::from_ptr(uts.machine.as_ptr()) }.to_string_lossy().into_owned();
    add("kernel", true, false, format!("{rel} {mach}"), 0);
    let root = unsafe { libc::geteuid() } == 0;
    add("root", root, true, format!("euid {}", unsafe { libc::geteuid() }), exit::PERMISSION);
    add("bpffs", Path::new("/sys/fs/bpf").is_dir(), false, "/sys/fs/bpf (needed for status counters)".into(), 0);
    if sys::lpm_risk(&rel) {
        add(
            "lpm_kernel",
            false,
            false,
            format!("kernel {rel} is in 6.6.0-6.6.46: LPM map updates may fault on UBSAN/FORTIFY builds (KITED_BYPASS is an LPM trie)"),
            0,
        );
    }
    match steer::load() {
        Ok((_, res)) => {
            add("bpf_load", true, true, "base tc programs loaded and passed the verifier".into(), 0);
            let all = steer::Wants { uid: true, v6: true, shared: true };
            let c = steer::choose(all, &res);
            for (name, r, what) in [
                ("feature_uid", &c.uid, "per-app selection"),
                ("feature_v6", &c.v6, "IPv6"),
                ("feature_shared", &c.shared, "hotspot/USB tethering"),
                ("feature_shared6", &c.shared6, "hotspot clients' IPv6"),
            ] {
                let (ok, d) = match r {
                    Ready::Failed(e) => (false, format!("{what}: program rejected ({e})")),
                    _ => (true, format!("{what}: programs loaded")),
                };
                add(name, ok, false, d, 0);
            }
        }
        Err(e) => {
            let code = e.code();
            add(
                "bpf_load",
                false,
                true,
                e.msg().to_string(),
                if code == exit::PERMISSION { code } else { exit::UNSUPPORTED },
            );
        }
    }
    if root {
        let lo = Nl::open().ok().and_then(|mut n| lo_ifindex(&mut n).ok());
        match lo.map(steer::ensure_clsact) {
            Some(Ok(created)) => {
                let how = if created { "added (empty, left in place)" } else { "already present" };
                add("clsact_lo", true, true, format!("clsact on lo {how}"), 0);
                let lo = lo.unwrap_or(1);
                let other = steer::foreign_at(lo, aya::programs::tc::TcAttachType::Ingress, o.tc_prio);
                add(
                    "tc_prio_lo_ingress_free",
                    other.is_none(),
                    true,
                    match &other {
                        Some(f) => format!("tc prio {} on lo ingress is used by {f}", o.tc_prio),
                        None => format!("tc prio {} on lo ingress is free", o.tc_prio),
                    },
                    exit::CONFLICT,
                );
            }
            Some(Err(e)) => add("clsact_lo", false, true, e.msg().to_string(), exit::UNSUPPORTED),
            None => add("clsact_lo", false, true, "no lo".into(), exit::UNSUPPORTED),
        }
    }
    if o.fake6.is_some() && o.v6 && root {
        // IPV6_FAKE needs a dummy link: create a throw-away one and delete it again
        const PROBE_IF: &str = "kitedprobe6";
        let r = Nl::open().and_then(|mut n| {
            let added = n.add_dummy_link(PROBE_IF);
            if let Some(l) = n.links().ok().and_then(|ls| ls.into_iter().find(|l| l.name == PROBE_IF)) {
                let _ = n.del_link(l.index);
            }
            added.or_else(|e| if e.raw_os_error() == Some(libc::EEXIST) { Ok(()) } else { Err(e) })
        });
        add(
            "dummy_link",
            r.is_ok(),
            false,
            match &r {
                Ok(()) => "dummy links can be created (fake IPv6)".into(),
                Err(e) => format!("cannot create a dummy link: {e} (fake IPv6 stays off; CONFIG_DUMMY?)"),
            },
            0,
        );
    }
    for p in
        [sys::SYSCTL_LO_ACCEPT_LOCAL, sys::SYSCTL_LO_RP_FILTER, sys::SYSCTL_ALL_RP_FILTER, sys::SYSCTL_FWMARK_ACCEPT]
    {
        add(p.trim_start_matches("/proc/sys/"), true, false, sys::read_sysctl(p).unwrap_or_else(|| "?".into()), 0);
    }
    let (t, u) = sys::listening(o.port);
    add("listener", t, false, format!("port {}: tcp={t} udp={u}", o.port), 0);
    if o.v6 {
        let (t6, u6) = sys::listening6(o.port);
        add("listener6", t6, false, format!("[::]:{}: tcp={t6} udp={u6} (IPv6 needs it)", o.port), 0);
    }
    if let Ok(mut n) = Nl::open() {
        if let (Ok(l), Ok(r), Ok(ru)) = (n.links(), n.routes4(), n.rules4()) {
            let ifs = sys::pick_ifaces(&o.ifaces, &l, &r, &ru);
            add(
                "uplinks",
                !ifs.is_empty(),
                false,
                format!(
                    "{} -> {:?} (android default table: {:?})",
                    o.ifaces.describe(),
                    ifs,
                    sys::android_default_rule(&ru, &r)
                ),
                0,
            );
            // Another tc program at our priority on the default network's interface means another
            // transparent proxy (or tool) is active: refuse. On the other uplinks it is only a
            // warning: kited steers the rest and reports that one (status / last_error).
            let dflt = sys::default_ifaces(&l, &r, &ru);
            for name in &ifs {
                let Some(link) = l.iter().find(|x| &x.name == name) else { continue };
                let other = steer::foreign_at(link.index, aya::programs::tc::TcAttachType::Egress, o.tc_prio);
                add(
                    &format!("tc_prio_{name}_egress_free"),
                    other.is_none(),
                    dflt.contains(name) || matches!(o.ifaces, IfaceMode::List(_)),
                    match &other {
                        Some(f) => format!("tc prio {} on {name} egress is used by {f}", o.tc_prio),
                        None => format!("tc prio {} on {name} egress is free", o.tc_prio),
                    },
                    exit::CONFLICT,
                );
            }
            let busy: Vec<String> = ru
                .iter()
                .filter(|x| x.fwmark & o.steer_mark != 0 && x.table != o.table)
                .map(|x| format!("pref {} fwmark {:#x}/{:#x} lookup {}", x.prio, x.fwmark, x.fwmask, x.table))
                .collect();
            add(
                "steer_mark_unused",
                busy.is_empty(),
                true,
                if busy.is_empty() {
                    format!("no other ip rule matches fwmark bit {:#x}", o.steer_mark)
                } else {
                    format!("other ip rules use fwmark bit {:#x}: {}", o.steer_mark, busy.join("; "))
                },
                exit::CONFLICT,
            );
        }
    }
    let ok = fatal.is_none();
    if o.json {
        println!("{}", json!({"version": VERSION, "ok": ok, "checks": checks}));
    } else {
        for c in &checks {
            println!(
                "[{}] {:<34} {}",
                if c["ok"].as_bool().unwrap() {
                    " ok "
                } else if c["critical"].as_bool().unwrap() {
                    "FAIL"
                } else {
                    "warn"
                },
                c["name"].as_str().unwrap(),
                c["detail"].as_str().unwrap()
            );
        }
        println!("{}", if ok { "probe: OK" } else { "probe: NOT SUPPORTED" });
    }
    fatal.unwrap_or(exit::OK)
}
