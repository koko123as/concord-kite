//! `kited status` and `kited probe`.
//! (split out of main.rs in r8-fix30; moved unchanged)
use super::*;

/// kited `probe`: (ok, exit status, checks).
pub(crate) fn probe(o: &Opts) -> (bool, i32, Vec<serde_json::Value>) {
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
            format!("kernel {rel} is in 6.6.0-6.6.46: LPM map updates may fault on UBSAN/FORTIFY builds (the direct tables are LPM tries, filled at start and on reload)"),
            0,
        );
    }
    match steer::load() {
        Ok((_, res)) => {
            add("bpf_load", true, true, "base tc programs loaded and passed the verifier".into(), 0);
            let all = steer::Wants { uid: true, v6: true, shared: true, cgroup: false };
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
    (ok, fatal.unwrap_or(exit::OK), checks)
}
