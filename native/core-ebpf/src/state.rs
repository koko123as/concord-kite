//! What kited added to the system and how it is taken down again (`kited down`, cleanup after
//! a crash), plus the small helpers the runner and probe share.
//! (split out of main.rs in r8-fix30; moved unchanged)
use super::*;

/// An IPv6 address as the 4 network-order words the eBPF side compares raw.
pub(crate) fn words6(a: Ipv6Addr) -> [u32; 4] {
    let b = a.octets();
    [0, 1, 2, 3].map(|i| u32::from_ne_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
}

/// uid -> U_* bits for KITED_UID: the listed uids (U_BYPASS in bypass mode, U_SELECT in proxy
/// mode) plus the uids whose IPv6 always stays direct (VoLTE/IMS 1000/1001, clatd 1029), as
/// tproxy.sh does.
/// The KITED_UID map: the per-app selection's bit for `uids`, `U_SYS6` for the IPv6 system uids,
/// `U_CNX` for the uids excluded from the CN direct networks (`cnx`).
pub(crate) fn uid_map(mode: u32, uids: &[u32], cnx: &[u32]) -> BTreeMap<u32, u8> {
    let mut m = BTreeMap::new();
    let bit = match mode {
        UID_MODE_BYPASS => U_BYPASS,
        UID_MODE_PROXY => U_SELECT,
        _ => 0,
    };
    if bit != 0 {
        for u in uids {
            m.insert(*u, bit);
        }
    }
    for u in [1000u32, 1001, 1029] {
        *m.entry(u).or_insert(0) |= U_SYS6;
    }
    for u in cnx {
        *m.entry(*u).or_insert(0) |= core_ebpf_common::U_CNX;
    }
    m
}

pub(crate) fn require_root() -> Result<(), Fail> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Fail::Perm("must run as root (su)".into()));
    }
    Ok(())
}

pub(crate) fn nl() -> Result<Nl, Fail> {
    Nl::open().map_err(|e| Fail::Error(format!("netlink: {e}")))
}

pub(crate) fn lo_ifindex(n: &mut Nl) -> Result<u32, Fail> {
    let links = n.links().map_err(|e| Fail::Error(format!("listing links: {e}")))?;
    links.iter().find(|l| l.name == "lo").map(|l| l.index).ok_or_else(|| Fail::Error("no lo interface".into()))
}

// ---------------------------------------------------------------- cleanup (down + exit path)

/// Undo everything recorded in `st` plus any kited filter left on any interface. Idempotent.
pub(crate) fn cleanup(st: &State, run_dir: &Path) {
    if let Ok(mut n) = Nl::open() {
        if let Ok(links) = n.links() {
            for l in &links {
                let k = steer::detach_by_name(l.index);
                if k > 0 {
                    log!("removed {k} kited filter(s) from {}", l.name);
                }
            }
        }
        if st.rule_installed || st.table != 0 {
            while n.del_rule(st.rule_pref, st.steer_mark, st.table).is_ok() {
                log!("removed ip rule pref {} fwmark {:#x} table {}", st.rule_pref, st.steer_mark, st.table);
            }
            if n.del_local_route(st.table, st.lo_ifindex).is_ok() {
                log!("removed local default route from table {}", st.table);
            }
        }
        for r in &st.extra_rules {
            while n.del_rule_ex(&r.spec()).is_ok() {
                log!("removed {}", r.spec().describe());
            }
        }
        if st.route6_installed && n.del_local_route6(st.table, st.lo_ifindex).is_ok() {
            log!("removed local ::/0 route from table {}", st.table);
        }
        if let Some(f) = &st.fake6 {
            undo_fake6(&mut n, f);
        }
        // The clsact qdisc on lo stays even when we added it: other programs may have attached
        // filters to it since, and deleting the qdisc would drop theirs too. An empty clsact
        // costs nothing.
    }
    for (path, v) in &st.sysctl_saved {
        match sys::write_sysctl(path, v) {
            Ok(()) => log!("restored {path} = {v}"),
            Err(e) => log!("restoring {path}: {e}"),
        }
    }
    if !st.pin_dir.is_empty() {
        let d = Path::new(&st.pin_dir);
        for m in [core_ebpf_common::MAP_STATS, core_ebpf_common::MAP_CONFIG] {
            let _ = std::fs::remove_file(d.join(m));
        }
        let _ = std::fs::remove_dir(d);
    }
    State::remove(run_dir);
}

/// Remove what `f` records for fake IPv6 (routes, then the dummy link or the address).
pub(crate) fn undo_fake6(n: &mut Nl, f: &Fake6Saved) {
    let Ok(links) = n.links() else {
        log!("fake IPv6 cleanup: cannot list links");
        return;
    };
    for u in fake6::cleanup_plan(f, &links) {
        let r = match &u {
            fake6::Undo::Route { table, oif, metric } => n.del_route6_dev(*table, *oif, *metric),
            fake6::Undo::Addr { ifindex, addr } => n.del_addr6(*ifindex, *addr),
            fake6::Undo::Link { ifindex } => n.del_link(*ifindex),
        };
        match (r, &u) {
            (Ok(()), fake6::Undo::Link { .. }) => log!("removed fake IPv6 dummy link {}", f.ifname),
            (Ok(()), _) => log!("removed fake IPv6 {u:?}"),
            // already gone (a route netd flushed with its table, the link deleted by someone)
            (Err(e), _) if matches!(e.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT) | Some(libc::ENODEV)) => {}
            (Err(e), _) => log!("fake IPv6 cleanup: {u:?}: {e}"),
        }
    }
}

/// Write one IPv6 sysctl of kited's own dummy link (never of another interface).
pub(crate) fn fake6_sysctl(key: &str, want: &str) {
    let path = format!("/proc/sys/net/ipv6/conf/{FAKE6_IFNAME}/{key}");
    if sys::read_sysctl(&path).is_some_and(|v| v != want) {
        if let Err(e) = sys::write_sysctl(&path, want) {
            log_limited!("setting {path}: {e}");
        }
    }
}

// ---------------------------------------------------------------- down / status / probe

pub(crate) fn down(o: &Opts) -> Result<(), Fail> {
    require_root()?;
    let st = State::load(&o.run_dir);
    if let Some(st) = &st {
        if st.pid == std::process::id() {
            return Err(Fail::Already("the data plane of this process is running: stop its handle".into()));
        }
        if st.pid != 0 && sys::pid_is_kited(st.pid) {
            log!("stopping pid {}", st.pid);
            unsafe { libc::kill(st.pid as i32, libc::SIGTERM) };
            let t0 = Instant::now();
            while sys::pid_is_kited(st.pid) && t0.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(100));
            }
            if sys::pid_is_kited(st.pid) {
                log!("pid {} did not exit, killing it", st.pid);
                unsafe { libc::kill(st.pid as i32, libc::SIGKILL) };
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    // The daemon cleans up itself; this pass catches crashes/SIGKILL and is a no-op otherwise.
    let mut st = st.or_else(|| State::load(&o.run_dir)).unwrap_or_default();
    if st.table == 0 {
        st.table = o.table;
        st.rule_pref = o.rule_pref;
        st.steer_mark = o.steer_mark;
        st.pin_dir = o.pin_dir.display().to_string();
        if let Ok(mut n) = Nl::open() {
            st.lo_ifindex = lo_ifindex(&mut n).unwrap_or(1);
        }
        // no state file: also remove the optional rules/route a crashed run may have left
        let (pref, mark, table) = (st.rule_pref, st.steer_mark, st.table);
        st.extra_rules = [(libc::AF_INET, false), (libc::AF_INET6, true), (libc::AF_INET6, false)]
            .iter()
            .map(|&(f, iif_lo)| SavedRule { family: f as u8, pref, mark, table, iif_lo })
            .collect();
        st.route6_installed = true;
        st.fake6 = Some(fake6::orphan_record());
    }
    cleanup(&st, &o.run_dir);
    Ok(())
}
