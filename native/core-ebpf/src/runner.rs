//! `kited up`: the runner (attach / steer / resync) and its event loop.
//! (split out of main.rs in r8-fix30; moved unchanged)
use super::*;

// ---------------------------------------------------------------- up

/// A wanted uplink whose attach failed (kept until it is attached or no longer wanted).
pub(crate) struct MissingRec {
    pub(crate) since_unix: u64,
    pub(crate) error: String,
    pub(crate) conflict: bool,
    /// an error a fresh kited may not hit (stale aya state, a transient kernel error) rather than
    /// a lasting refusal (another filter at our tc priority, unsupported device, permission)
    pub(crate) escalate: bool,
}

/// What one resync found and did.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Outcome {
    /// tc attach/detach operations attempted (they produce tc netlink events of our own)
    pub(crate) tc_changes: usize,
    /// every wanted uplink and lo have their filter
    pub(crate) healthy: bool,
}

pub(crate) struct Runner {
    pub(crate) o: Opts,
    pub(crate) st: State,
    pub(crate) steer: Steer,
    /// last logged uplink decision, so every change (and only a change) reaches the log
    pub(crate) last_choice: String,
    pub(crate) missing: BTreeMap<String, MissingRec>,
    /// since when an escalating problem (lo or an uplink without its filter) persists
    pub(crate) stale_since: Option<Instant>,
    /// default network + its addresses at the last resync (None before the first)
    pub(crate) last_sig: Option<String>,
    /// last reported problem text ("" = healthy), so the log/event fires on changes only
    pub(crate) last_problem: String,
    /// the current stale episode already had its in-process rebuild
    pub(crate) rebuilt: bool,
    /// `F_*` bits currently written to the config map (u32::MAX = write on the next update)
    pub(crate) features: u32,
    /// modification time of --uid-file at the last load (None = load on the next resync)
    pub(crate) uid_mtime: Option<std::time::SystemTime>,
    /// modification times of --uid-file and the CN exclude file at the last load
    pub(crate) uid_sig: (Option<std::time::SystemTime>, Option<std::time::SystemTime>),
    /// wanted downstream interfaces whose ingress attach failed
    pub(crate) dn_missing: BTreeMap<String, MissingRec>,
    /// the IPv6 rule(s) and `local ::/0` route are in place
    pub(crate) v6_routing: bool,
    /// IPV6_FAKE: ifindex of the dummy link while it is ready (up, fake address on it)
    pub(crate) fake6_idx: Option<u32>,
    /// IPV6_FAKE: why the dummy link is not ready (reported as feature fake6 "failed")
    pub(crate) fake6_err: Option<String>,
    /// the dummy link cannot be created at all (no CONFIG_DUMMY): not retried
    pub(crate) fake6_perm: bool,
}

impl Runner {
    pub(crate) fn new(o: Opts, st: State, steer: Steer) -> Self {
        Runner {
            o,
            st,
            steer,
            last_choice: String::new(),
            missing: BTreeMap::new(),
            stale_since: None,
            last_sig: None,
            last_problem: String::new(),
            rebuilt: false,
            features: u32::MAX,
            uid_mtime: None,
            uid_sig: (None, None),
            dn_missing: BTreeMap::new(),
            v6_routing: false,
            fake6_idx: None,
            fake6_err: None,
            fake6_perm: false,
        }
    }

    /// The fwmark rules this run needs besides the IPv4 `iif lo` one: the iif-less rule for
    /// packets arriving on a downstream interface (hotspot), and the IPv6 rules.
    pub(crate) fn extra_rule_specs(&self) -> Vec<RuleSpec> {
        let (pref, mark, table) = (self.o.rule_pref, self.o.steer_mark, self.o.table);
        let c = &self.steer.choice;
        let mut v = Vec::new();
        if c.shared.ok() {
            v.push(RuleSpec { family: libc::AF_INET as u8, pref, mark, table, iif_lo: false });
        }
        if c.v6.ok() {
            v.push(RuleSpec { family: libc::AF_INET6 as u8, pref, mark, table, iif_lo: true });
            if c.shared6.ok() {
                v.push(RuleSpec { family: libc::AF_INET6 as u8, pref, mark, table, iif_lo: false });
            }
        }
        v
    }

    /// Add the extra rules (and, for IPv6, the `local ::/0 dev lo` route); missing ones are added
    /// again on every resync. Sets `v6_routing`.
    pub(crate) fn ensure_extra_routing(
        &mut self,
        n: &mut Nl,
        rules4: &[netlink::Rule],
        rules6: Option<&[netlink::Rule]>,
    ) {
        let mut v6_ok = true;
        for r in self.extra_rule_specs() {
            let is6 = r.family == libc::AF_INET6 as u8;
            let have = if is6 { rules6.map(|rs| r.present_in(rs)) } else { Some(r.present_in(rules4)) };
            if have == Some(true) {
                continue;
            }
            let rec = SavedRule::from_spec(&r);
            if !self.st.extra_rules.contains(&rec) {
                self.st.extra_rules.push(rec);
            }
            match n.add_rule_ex(&r) {
                Ok(()) => log!("{} added", r.describe()),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => {
                    log_limited!("adding {} failed: {e}", r.describe());
                    if is6 && r.iif_lo {
                        v6_ok = false;
                    }
                }
            }
        }
        if self.steer.choice.v6.ok() {
            let have = n
                .routes6()
                .map(|rs| rs.iter().any(|r| r.table == self.o.table && r.dst_len == 0 && r.rtype == 2))
                .unwrap_or(false);
            if !have {
                self.st.route6_installed = true;
                match n.add_local_route6(self.o.table, self.st.lo_ifindex) {
                    Ok(()) => log!("ip -6 route add local ::/0 dev lo table {}", self.o.table),
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(e) => {
                        log_limited!("adding local ::/0 route failed: {e}");
                        v6_ok = false;
                    }
                }
            }
        }
        self.v6_routing = self.steer.choice.v6.ok() && v6_ok;
    }

    /// (Re)load --uid-file and the CN exclude file (`direct-cn-exclude-uid-file`, only while CN
    /// networks are direct) into KITED_UID when either changed (or was never loaded).
    pub(crate) fn load_uids(&mut self) {
        let mt = |f: &Option<std::path::PathBuf>| {
            f.as_ref().and_then(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
        };
        let cnx_file = self.o.cn_exclude_file.clone().filter(|_| self.o.has_cn());
        let sig = (mt(&self.o.uid_file), mt(&cnx_file));
        if self.uid_mtime.is_some() && sig == self.uid_sig {
            return;
        }
        let uids = match &self.o.uid_file {
            Some(f) => sys::parse_uids(&std::fs::read_to_string(f).unwrap_or_else(|e| {
                log_limited!("reading {}: {e} (no app selected)", f.display());
                String::new()
            })),
            None => Vec::new(),
        };
        let cnx = match &cnx_file {
            Some(f) => {
                let (v, w) = crate::cnx::read_uids(f);
                if let Some(w) = w {
                    log_limited!("WARNING: {w}");
                }
                v
            }
            None => Vec::new(),
        };
        match self.steer.set_uids(&uid_map(self.o.uid_mode, &uids, &cnx)) {
            Ok(()) => {
                if let Some(f) = &self.o.uid_file {
                    log!(
                        "per-app selection ({}): {} uid(s) from {}",
                        if self.o.uid_mode == UID_MODE_PROXY { "only these are proxied" } else { "these go direct" },
                        uids.len(),
                        f.display()
                    );
                }
                if let Some(f) = &cnx_file {
                    log!(
                        "CN direct networks: {} uid(s) excluded (steered to the core) from {}",
                        cnx.len(),
                        f.display()
                    );
                }
                self.st.uid_count = uids.len();
                self.st.cn_exclude_count = cnx.len();
                self.uid_mtime = Some(sig.0.unwrap_or(std::time::UNIX_EPOCH));
                self.uid_sig = sig;
            }
            Err(e) => log_limited!("writing uid map: {}", e.msg()),
        }
    }

    /// Work out which optional features are usable right now: their config bits and one state
    /// line per feature (`publish_features` writes the bits and tells the supervisor about every
    /// change with `feature` events: it applies the shell fallback of a feature that is not active).
    pub(crate) fn compute_features(&self) -> (u32, BTreeMap<String, String>) {
        let c = self.steer.choice.clone();
        let mut bits = 0;
        let mut st: BTreeMap<String, String> = BTreeMap::new();
        let ready = |r: &Ready| match r {
            Ready::Off => Some("off".to_string()),
            Ready::Failed(e) => Some(format!("failed: {e}")),
            Ready::Ok => None,
        };
        let uid = ready(&c.uid).unwrap_or_else(|| {
            bits |= F_UID;
            "active".into()
        });
        st.insert("uid".into(), uid);
        let v6 = ready(&c.v6).unwrap_or_else(|| {
            if !self.v6_routing {
                "inactive: ip -6 rule / local ::/0 route could not be added".into()
            } else if !sys::listening6(self.o.port).0 {
                format!("inactive: the core does not listen on [::]:{} (TCP)", self.o.port)
            } else {
                bits |= F_V6;
                "active".into()
            }
        });
        st.insert("v6".into(), v6);
        let shared = ready(&c.shared).unwrap_or_else(|| {
            bits |= F_SHARED;
            "active".into()
        });
        st.insert("shared".into(), shared);
        if self.o.cgroup {
            st.insert("cgroup".into(), cgroup_state(&c.cgroup, self.steer.cgroup_attached()));
        }
        if self.o.v6 && !self.o.shared.is_empty() {
            let s6 = match &c.shared6 {
                Ready::Ok if bits & F_V6 != 0 => "active".to_string(),
                Ready::Ok => "inactive: IPv6 not active".into(),
                Ready::Failed(e) => format!("failed: {e}"),
                Ready::Off => "inactive: needs the hotspot and IPv6 features".into(),
            };
            st.insert("shared6".into(), s6);
        }
        (bits, st)
    }

    /// Write the feature bits to the config map and emit a `feature` event for every change.
    pub(crate) fn publish_features(&mut self, bits: u32, st: BTreeMap<String, String>) {
        if bits != self.features {
            let mut cfg = self.o.bpf_config(self.st.lo_ifindex);
            cfg.features = bits;
            match self.steer.set_config(cfg) {
                Ok(()) => self.features = bits,
                Err(e) => log_limited!("writing config: {}", e.msg()),
            }
        }
        for (k, v) in &st {
            if self.st.features.get(k) != Some(v) {
                log!("feature {k}: {v}");
                let (state, msg) = v.split_once(": ").unwrap_or((v.as_str(), ""));
                emit(self.o.json, json!({"event": "feature", "name": k, "state": state, "message": msg}));
            }
        }
        self.st.features = st;
    }

    /// IPV6_FAKE: the fake source address when the feature is wanted and kited's IPv6 programs
    /// loaded (without them nothing could steer what goes into the dummy link).
    pub(crate) fn fake6_wanted(&self) -> Option<Ipv6Addr> {
        self.o.fake6.filter(|_| self.o.v6 && self.steer.choice.v6.ok())
    }

    /// IPV6_FAKE: make sure the dummy link exists, is up and carries the fake address. Recorded in
    /// the state before it is created, so a crash in between still gets it removed.
    pub(crate) fn ensure_fake6_link(&mut self, n: &mut Nl) {
        let Some(fake) = self.fake6_wanted() else {
            self.fake6_idx = None;
            return;
        };
        if self.fake6_perm {
            return;
        }
        let links = match n.links() {
            Ok(l) => l,
            Err(e) => {
                log_limited!("fake IPv6: listing links: {e} (retrying)");
                return;
            }
        };
        let mut link = links.iter().find(|l| l.name == FAKE6_IFNAME).cloned();
        if link.is_none() {
            self.st.fake6 = Some(Fake6Saved {
                ifname: FAKE6_IFNAME.into(),
                addr: fake.to_string(),
                link_created: true,
                metric: FAKE6_METRIC,
                ..Default::default()
            });
            self.save();
            match n.add_dummy_link(FAKE6_IFNAME) {
                Ok(()) => log!("fake IPv6: created dummy link {FAKE6_IFNAME}"),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => {
                    let perm = fake6::permanent_link_error(&e);
                    let hint = if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
                        " (kernel without dummy interface support, CONFIG_DUMMY)"
                    } else {
                        ""
                    };
                    let msg = format!("cannot create the dummy link {FAKE6_IFNAME}: {e}{hint}");
                    log_limited!("fake IPv6 OFF: {msg}{}", if perm { "; not retried" } else { "; retrying" });
                    self.fake6_err = Some(msg);
                    self.fake6_perm = perm;
                    self.fake6_idx = None;
                    self.st.fake6 = None;
                    self.save();
                    return;
                }
            }
            link = n.links().ok().and_then(|l| l.into_iter().find(|l| l.name == FAKE6_IFNAME));
        }
        let Some(l) = link else {
            self.fake6_err = Some(format!("dummy link {FAKE6_IFNAME} not found after creating it"));
            self.fake6_idx = None;
            return;
        };
        // our own link only: IPv6 on, no router advertisements, no DAD
        fake6_sysctl("disable_ipv6", "0");
        fake6_sysctl("accept_ra", "0");
        fake6_sysctl("accept_dad", "0");
        if !l.up {
            if let Err(e) = n.set_link_up(l.index) {
                log_limited!("fake IPv6: setting {FAKE6_IFNAME} up: {e}");
            }
        }
        let addrs = n.addrs6().unwrap_or_default();
        // an address left by a run with another FAKE6_PREFER / FAKE6 (the link survived): removed,
        // so the routes' source and the dummy never disagree
        for old in fake6::stale_addrs(&addrs, l.index, &fake) {
            match n.del_addr6(l.index, old) {
                Ok(()) => log!("fake IPv6: removed the old address {old} from {FAKE6_IFNAME}"),
                Err(e) => log_limited!("fake IPv6: removing {old} from {FAKE6_IFNAME}: {e}"),
            }
        }
        let has_addr = addrs.iter().any(|(i, x)| *i == l.index && *x == fake);
        if !has_addr {
            match n.add_addr6(l.index, fake) {
                Ok(()) => log!("fake IPv6: {fake}/128 on {FAKE6_IFNAME} (nodad)"),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => {
                    let msg = format!("cannot add {fake}/128 to {FAKE6_IFNAME}: {e}");
                    log_limited!("fake IPv6 OFF: {msg}; retrying");
                    self.fake6_err = Some(msg);
                    self.fake6_idx = None;
                    return;
                }
            }
        }
        self.fake6_err = None;
        self.fake6_idx = Some(l.index);
        let rec = self.st.fake6.get_or_insert_with(Fake6Saved::default);
        rec.ifname = FAKE6_IFNAME.into();
        rec.ifindex = l.index;
        rec.addr = fake.to_string();
        rec.link_created = true;
        rec.metric = FAKE6_METRIC;
    }

    /// IPV6_FAKE: converge the fake default routes to the networks without real IPv6 (none while
    /// kited's IPv6 is not active). Returns the feature state ("fake6"), None when not configured.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sync_fake6_routes(
        &mut self,
        n: &mut Nl,
        v6_active: bool,
        links: &[netlink::Link],
        routes4: &[netlink::Route],
        rules4: &[netlink::Rule],
        uplinks: &BTreeSet<String>,
    ) -> Option<String> {
        if self.o.fake6.is_none() || !self.o.v6 {
            return None;
        }
        let Some(fake) = self.fake6_wanted() else {
            return Some("inactive: IPv6 programs not loaded".into());
        };
        let Some(idx) = self.fake6_idx else {
            return Some(match &self.fake6_err {
                Some(e) => format!("failed: {e}"),
                None => "inactive: dummy link not ready".into(),
            });
        };
        let (routes6, addrs6) = match (n.routes6(), n.addrs6()) {
            (Ok(r), Ok(a)) => (r, a),
            (r, a) => {
                let e = r.err().or(a.err()).map(|e| e.to_string()).unwrap_or_default();
                log_limited!("fake IPv6: netlink dump failed ({e}); retrying");
                return self.st.features.get("fake6").cloned();
            }
        };
        let want = if v6_active {
            fake6::wanted_tables(links, routes4, &routes6, &addrs6, rules4, uplinks, Some(idx), &fake, self.o.table)
        } else {
            BTreeSet::new()
        };
        let mut have = fake6::present_tables(&routes6, idx);
        let before = have.clone();
        for t in before.difference(&want) {
            match n.del_route6_dev(*t, idx, FAKE6_METRIC) {
                Ok(()) => {
                    have.remove(t);
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH) | Some(libc::ENOENT)) => {
                    have.remove(t);
                }
                Err(e) => log_limited!("fake IPv6: removing the default route from table {t}: {e}"),
            }
        }
        for t in want.difference(&before) {
            match n.add_route6_dev(*t, idx, fake, FAKE6_METRIC) {
                Ok(()) => {
                    have.insert(*t);
                }
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                    have.insert(*t);
                }
                Err(e) => log_limited!("fake IPv6: adding the default route to table {t}: {e} (retrying)"),
            }
        }
        let names: Vec<String> = have
            .iter()
            .map(|t| {
                let ifs: BTreeSet<&str> = routes4
                    .iter()
                    .filter(|r| r.table == *t && r.dst_len == 0)
                    .filter_map(|r| r.oif.and_then(|i| links.iter().find(|l| l.index == i)).map(|l| l.name.as_str()))
                    .collect();
                format!("{t} ({})", ifs.into_iter().collect::<Vec<_>>().join(","))
            })
            .collect();
        if have != before
            || self.st.fake6.as_ref().is_some_and(|f| f.tables.iter().copied().collect::<BTreeSet<_>>() != have)
        {
            log!(
                "fake IPv6 default route (dev {FAKE6_IFNAME} src {fake}) in: {}",
                if names.is_empty() {
                    "no table (every network has IPv6, or none is up)".into()
                } else {
                    names.join(", ")
                }
            );
        }
        if let Some(f) = self.st.fake6.as_mut() {
            f.tables = have.into_iter().collect();
            f.nets = names;
        }
        Some(if v6_active { "active".into() } else { "inactive: IPv6 not active".into() })
    }

    /// Attach/detach the downstream programs to follow the hotspot / USB tethering interfaces.
    /// Returns the downstream names (taken out of the uplinks) and how many tc changes it made.
    pub(crate) fn sync_downstream(
        &mut self,
        links: &[netlink::Link],
        default_ifaces: &[String],
    ) -> (Vec<String>, usize) {
        if self.steer.choice.dn.is_none() {
            return (Vec::new(), 0);
        }
        let want: BTreeSet<String> = sys::pick_downstream(&self.o.shared, links, default_ifaces).into_iter().collect();
        let have = self.steer.downstream_names();
        let mut changes = 0;
        for gone in have.difference(&want) {
            changes += 1;
            self.steer.detach_downstream(gone);
        }
        for new in want.difference(&have) {
            let Some(l) = links.iter().find(|l| &l.name == new) else { continue };
            changes += 1;
            match self.steer.attach_downstream(&l.name, l.index, Kind::from_hwtype(l.hwtype)) {
                Ok(()) => {
                    self.dn_missing.remove(&l.name);
                }
                Err(e) => {
                    log_limited!(
                        "ERROR attaching hotspot program to {}: {} (its clients are NOT proxied; retrying)",
                        l.name,
                        e.msg()
                    );
                    if !self.dn_missing.contains_key(&l.name) {
                        emit(
                            self.o.json,
                            json!({"event": "shared_error", "ifname": l.name, "code": e.code(), "message": e.msg()}),
                        );
                    }
                    let since_unix = self.dn_missing.get(&l.name).map(|m| m.since_unix).unwrap_or_else(sys::now_unix);
                    self.dn_missing.insert(
                        l.name.clone(),
                        MissingRec {
                            since_unix,
                            error: e.msg().to_string(),
                            conflict: matches!(e, Fail::Conflict(_)),
                            escalate: false,
                        },
                    );
                }
            }
        }
        let attached = self.steer.downstream_names();
        self.dn_missing.retain(|k, _| want.contains(k) && !attached.contains(k));
        if want != have {
            emit(self.o.json, json!({"event": "shared", "ifaces": attached}));
        }
        (want.into_iter().collect(), changes)
    }

    /// In-process rebuild after a problem outlasted the retries: load the programs afresh (new
    /// aya objects, no remembered links), re-pin the maps, attach lo and every uplink again.
    pub(crate) fn rebuild(&mut self) -> Outcome {
        log!("rebuilding: loading the eBPF programs again and re-attaching everything ({})", self.problem());
        // the options change only with the new programs (CN networks left out when refused)
        let mut o = self.o.clone();
        let new = match new_steer(&mut o, self.st.lo_ifindex) {
            Ok(s) => {
                self.o = o;
                s
            }
            Err(e) => {
                log!("rebuild: loading failed ({}); keeping the current attachments", e.msg());
                return Outcome::default();
            }
        };
        self.steer.detach_all();
        // the old programs and links go with the old object (filters already detached above)
        self.steer = new;
        if self.st.pinned {
            if let Err(e) = self.steer.pin(&self.o.pin_dir) {
                log!("rebuild: pinning maps failed ({e}); 'status' counters may be stale");
            }
        }
        let lo = self.st.lo_ifindex;
        if let Err(e) = steer::ensure_clsact(lo).and_then(|_| self.steer.attach_lo(lo)) {
            log!("rebuild: attaching lo failed ({}); retried on every resync", e.msg());
        }
        if self.o.cgroup {
            let r = crate::cgroup::resolve(self.o.cgroup_path.as_deref())
                .map_err(Fail::Unsupported)
                .and_then(|p| self.steer.attach_cgroup(&p));
            if let Err(e) = r {
                log!("rebuild: attaching the cgroup hooks failed ({}); local traffic is not steered", e.msg());
            }
        }
        self.missing.clear();
        self.dn_missing.clear();
        self.last_choice.clear();
        // the new maps start empty: features (config bits) and uids are written again
        self.features = u32::MAX;
        self.uid_mtime = None;
        let mut out = self.resync();
        out.tc_changes += 1;
        out
    }

    pub(crate) fn save(&mut self) {
        self.st.attached = self.steer.attached();
        self.st.lo_attached = self.steer.lo_ok();
        self.st.missing = self
            .missing
            .iter()
            .map(|(k, m)| sys::Missing {
                ifname: k.clone(),
                since_unix: m.since_unix,
                error: m.error.clone(),
                conflict: m.conflict,
            })
            .collect();
        self.st.shared = self.steer.downstream_attached();
        self.st.shared_missing = self
            .dn_missing
            .iter()
            .map(|(k, m)| sys::Missing {
                ifname: k.clone(),
                since_unix: m.since_unix,
                error: m.error.clone(),
                conflict: m.conflict,
            })
            .collect();
        if let Err(e) = self.st.save(&self.o.run_dir) {
            log_limited!("writing state: {e}");
        }
        crate::worker::publish(self);
    }

    /// A reload that needs no new programs (`Opts::needs_restart` false): take the options,
    /// install a new generation of the direct tables when the bypass list or the CN networks
    /// (switch or file contents) changed, write the config map and the uid map again on the next
    /// resync.
    pub(crate) fn apply_in_place(&mut self, n: Opts) {
        let direct_changed = self.o.direct_changed(&n);
        // what the direct tables hold now, put back when the new generation cannot be installed
        // (so the next reload compares against what the kernel really has)
        let old = (self.o.bypass.clone(), self.o.default_bypass, self.o.direct_cn4.clone(), self.o.direct6.clone());
        self.o = n;
        if direct_changed {
            let mut r = self.steer.set_direct(&self.o.direct4_tagged(), &self.o.direct6_tagged());
            if let Err(e) = &r {
                if self.o.has_cn() {
                    log!(
                        "WARNING: reload: the direct tables refused the CN networks ({}); trying without them",
                        e.msg()
                    );
                    self.o.drop_cn();
                    r = self.steer.set_direct(&self.o.direct4_tagged(), &[]);
                }
            }
            match r {
                Ok(()) => {
                    self.st.bypass = self.o.bypass_all().iter().map(|c| c.to_string()).collect();
                    log!("reload: direct tables replaced ({})", self.o.cn_summary());
                }
                Err(e) => {
                    log!("reload: direct tables (kept the previous generation): {}", e.msg());
                    (self.o.bypass, self.o.default_bypass, self.o.direct_cn4, self.o.direct6) = old;
                }
            }
        }
        self.st.tcp = self.o.tcp;
        self.st.udp = self.o.udp;
        self.st.skip_dns = !self.o.steer_dns;
        self.st.ifaces_mode = self.o.ifaces.describe();
        self.st.shared_patterns = self.o.shared.clone();
        self.features = u32::MAX;
        self.uid_mtime = None;
        self.last_choice.clear();
    }

    /// One line naming what is not steered right now; "" when everything wanted is.
    pub(crate) fn problem(&self) -> String {
        let mut p: Vec<String> = Vec::new();
        if !self.steer.lo_ok() {
            p.push("lo ingress filter missing (steered packets cannot reach the core)".into());
        }
        for (k, m) in &self.missing {
            p.push(format!("{k}: {}{}", if m.conflict { "conflict: " } else { "" }, m.error));
        }
        p.join("; ")
    }

    pub(crate) fn missing_json(&self) -> Vec<serde_json::Value> {
        self.missing
            .iter()
            .map(|(k, m)| json!({"ifname": k, "since_unix": m.since_unix, "conflict": m.conflict, "error": m.error}))
            .collect()
    }

    pub(crate) fn set_sysctl(&mut self, path: &str, want: &str, only_if: Option<&str>) {
        let Some(cur) = sys::read_sysctl(path) else {
            log!("sysctl {path} not readable");
            return;
        };
        if cur == want || only_if.is_some_and(|c| c != cur) {
            return;
        }
        match sys::write_sysctl(path, want) {
            Ok(()) => {
                log!("set {path} = {want} (was {cur})");
                self.st.sysctl_saved.entry(path.to_string()).or_insert(cur);
            }
            Err(e) => log!("setting {path}: {e}"),
        }
    }

    /// Network plumbing the steered packets need (see ebpf/src/main.rs step 4).
    pub(crate) fn setup_routing(&mut self) -> Result<(), Fail> {
        // Locally delivered packets with one of our own addresses as source must pass
        // fib_validate_source (net/ipv4/fib_frontend.c): accept_local on lo, no strict rp_filter.
        self.set_sysctl(sys::SYSCTL_LO_ACCEPT_LOCAL, "1", None);
        self.set_sysctl(sys::SYSCTL_LO_RP_FILTER, "0", None);
        // IN_DEV_RPFILTER takes max(all, lo): strict (1) on "all" would still reject; loose is enough.
        self.set_sysctl(sys::SYSCTL_ALL_RP_FILTER, "2", Some("1"));
        self.save();
        let mut n = nl()?;
        let (pref, mark, table, lo) = (self.o.rule_pref, self.o.steer_mark, self.o.table, self.st.lo_ifindex);
        match n.add_rule(pref, mark, table) {
            Ok(()) => log!("ip rule add pref {pref} fwmark {mark:#x}/{mark:#x} iif lo lookup {table}"),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => log!("ip rule already present"),
            Err(e) => return Err(Fail::Error(format!("adding ip rule: {e}"))),
        }
        self.st.rule_installed = true;
        self.save();
        match n.add_local_route(table, lo) {
            Ok(()) => log!("ip route add local 0.0.0.0/0 dev lo table {table}"),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => log!("local route already present"),
            Err(e) => return Err(Fail::Error(format!("adding local route: {e}"))),
        }
        self.st.route_installed = true;
        let rules4 = n.rules4().unwrap_or_default();
        let rules6 = if self.steer.choice.v6.ok() { n.rules6().ok() } else { None };
        self.ensure_extra_routing(&mut n, &rules4, rules6.as_deref());
        self.save();
        Ok(())
    }

    /// Re-read links/addresses/routes/rules and converge attachments to the wanted uplinks.
    pub(crate) fn resync(&mut self) -> Outcome {
        let mut out = Outcome::default();
        let json_out = self.o.json;
        let mut n = match Nl::open() {
            Ok(n) => n,
            Err(e) => {
                log_limited!("resync: netlink: {e} (retrying)");
                return out;
            }
        };
        // fake IPv6: the dummy link first, so the dumps below already see it
        self.ensure_fake6_link(&mut n);
        let (links, routes, rules, addrs) = match (n.links(), n.routes4(), n.rules4(), n.addrs4()) {
            (Ok(l), Ok(rt), Ok(ru), Ok(ad)) => (l, rt, ru, ad),
            (l, rt, ru, ad) => {
                let e = [l.err(), rt.err(), ru.err(), ad.err()].into_iter().flatten().next();
                log_limited!(
                    "resync: netlink dump failed ({}); retrying",
                    e.map(|e| e.to_string()).unwrap_or_default()
                );
                return out;
            }
        };
        let local: BTreeSet<Ipv4Addr> = addrs.iter().map(|(_, a)| *a).collect();
        if let Err(e) = self.steer.set_local(&local) {
            log_limited!("updating local addresses: {}", e.msg());
        }
        if self.steer.choice.v6.ok() {
            match n.addrs6() {
                Ok(a6) => {
                    let local6: BTreeSet<Ipv6Addr> = a6.iter().map(|(_, a)| *a).collect();
                    if let Err(e) = self.steer.set_local6(&local6) {
                        log_limited!("updating local IPv6 addresses: {}", e.msg());
                    }
                }
                Err(e) => log_limited!("resync: listing IPv6 addresses: {e}"),
            }
        }
        self.load_uids();
        // keep our rule/route even if something flushed them
        let rule_ok = RuleSpec::v4_lo(self.o.rule_pref, self.o.steer_mark, self.o.table).present_in(&rules);
        if !rule_ok {
            match n.add_rule(self.o.rule_pref, self.o.steer_mark, self.o.table) {
                Ok(()) => log!("ip rule was missing, re-added"),
                Err(e) => log_limited!("ip rule is missing and re-adding it failed: {e}"),
            }
        }
        let route_ok = routes.iter().any(|r| r.table == self.o.table && r.dst_len == 0 && r.rtype == 2);
        if !route_ok {
            match n.add_local_route(self.o.table, self.st.lo_ifindex) {
                Ok(()) => log!("local route was missing, re-added"),
                Err(e) => log_limited!("local route is missing and re-adding it failed: {e}"),
            }
        }

        if self.st.rule_installed {
            let rules6 = if self.steer.choice.v6.ok() { n.rules6().ok() } else { None };
            self.ensure_extra_routing(&mut n, &rules, rules6.as_deref());
        }

        // The sysctls steered packets need on lo: if something reset them, steered packets fail
        // fib_validate_source and are dropped (no connectivity until kited is restarted).
        if self.st.rule_installed {
            self.recheck_sysctls();
        }

        // an interface re-created under the same name (Wi-Fi HAL, network switch) has a new
        // ifindex and none of our filters: forget the old attachment so it is attached again
        let mut changed = self.steer.forget_stale(&links) > 0;
        // what the kernel really has, not what we remember (someone may have deleted a filter);
        // lo ingress is re-attached here, every resync until it works
        out.tc_changes += self.steer.verify_kernel();

        let dflt = sys::default_ifaces(&links, &routes, &rules);
        let (downstream, dn_changes) = self.sync_downstream(&links, &dflt);
        out.tc_changes += dn_changes;
        let mut want: BTreeSet<String> =
            sys::pick_uplinks(&self.o.ifaces, &links, &routes, &rules, &downstream).into_iter().collect();
        // ebpf.exclude-ifaces: never attached, whatever the selection says
        want.retain(|n| !sys::iface_matches(&self.o.exclude, n));
        // the uplinks proper (fake IPv6 routes go to their networks' tables)
        let uplinks = want.clone();
        // kited's own dummy link gets the uplink program too (apps' fake-source IPv6 leaves there)
        if self.fake6_idx.is_some_and(|i| links.iter().any(|l| l.index == i && l.name == FAKE6_IFNAME)) {
            want.insert(FAKE6_IFNAME.to_string());
        }
        let sig = sys::default_network_signature(&links, &routes, &rules, &addrs);
        let choice = match &self.o.ifaces {
            IfaceMode::Auto => {
                let ifs: Vec<String> = want
                    .iter()
                    .map(|n| format!("{n}#{}", links.iter().find(|l| &l.name == n).map(|l| l.index).unwrap_or(0)))
                    .collect();
                let dn = match sys::android_default_rule(&rules, &routes) {
                    Some((t, p)) => {
                        format!("rule pref {p} -> table {t} -> {:?}", sys::default_ifaces(&links, &routes, &rules))
                    }
                    None => format!("main table -> {:?}", sys::default_ifaces(&links, &routes, &rules)),
                };
                format!("uplinks (every interface with an IPv4 default route): {ifs:?}; default network: {dn}")
            }
            IfaceMode::List(_) => format!("uplinks (fixed list): {want:?}"),
        };
        if choice != self.last_choice {
            log!("{choice}");
            self.last_choice = choice;
        }
        let have = self.steer.attached_names();
        if want != have {
            changed = true;
            for gone in have.difference(&want) {
                out.tc_changes += 1;
                self.steer.detach_uplink(gone);
            }
            for new in want.difference(&have) {
                let Some(l) = links.iter().find(|l| &l.name == new) else { continue };
                out.tc_changes += 1;
                match self.steer.attach_uplink(&l.name, l.index, Kind::from_hwtype(l.hwtype)) {
                    Ok(()) => {
                        self.missing.remove(&l.name);
                    }
                    Err(e) => {
                        log_limited!("ERROR attaching {}: {} (this uplink is NOT steered; retrying)", l.name, e.msg());
                        let conflict = matches!(e, Fail::Conflict(_));
                        if !self.missing.contains_key(&l.name) {
                            emit(
                                json_out,
                                json!({"event": "attach_error", "ifname": l.name, "code": e.code(), "message": e.msg()}),
                            );
                        }
                        let since_unix = self.missing.get(&l.name).map(|m| m.since_unix).unwrap_or_else(sys::now_unix);
                        self.missing.insert(
                            l.name.clone(),
                            MissingRec {
                                since_unix,
                                error: e.msg().to_string(),
                                conflict,
                                escalate: matches!(e, Fail::Error(_)),
                            },
                        );
                    }
                }
            }
            if want.is_empty() {
                log!("no uplink right now (offline?); waiting for a default route");
            }
        }
        let attached = self.steer.attached_names();
        self.missing.retain(|k, _| want.contains(k) && !attached.contains(k));

        // the default network changed (another network, or the same interface with another
        // address after a Wi-Fi AP switch): the supervisor tells the core to drop its old
        // connections and DNS cache, which still belong to the previous network
        self.st.default_network = sig.clone();
        if let Some(prev) = &self.last_sig {
            if *prev != sig && !sig.is_empty() {
                log!("default network changed: {prev:?} -> {sig:?}");
                emit(json_out, json!({"event": "netchange", "from": prev, "to": sig}));
            }
        }
        self.last_sig = Some(sig);

        let lo_ok = self.steer.lo_ok();
        out.healthy = lo_ok && self.missing.is_empty();
        if !lo_ok || self.missing.values().any(|m| m.escalate) {
            self.stale_since.get_or_insert_with(Instant::now);
        } else {
            self.stale_since = None;
        }
        let (bits, mut feats) = self.compute_features();
        if let Some(f) = self.sync_fake6_routes(&mut n, bits & F_V6 != 0, &links, &routes, &rules, &uplinks) {
            feats.insert("fake6".into(), f);
        }
        self.publish_features(bits, feats);
        let problem = self.problem();
        if problem != self.last_problem {
            if problem.is_empty() {
                log!("every wanted uplink and lo are steered again");
                emit(json_out, json!({"event": "healthy"}));
            } else {
                log!("NOT steered right now: {problem}");
                emit(
                    json_out,
                    json!({
                        "event": "stale",
                        "lo": lo_ok,
                        "missing": self.missing_json(),
                        // for the supervisor's sh: FAIL_MODE=closed blocks exactly these (all when !lo)
                        "missing_ifaces": self.missing.keys().cloned().collect::<Vec<_>>().join(" "),
                        "message": problem,
                    }),
                );
            }
            self.last_problem = problem;
        }
        self.save();
        if changed {
            emit(json_out, json!({"event": "ifaces", "ifaces": self.steer.attached_names()}));
        }
        out
    }

    pub(crate) fn recheck_sysctls(&mut self) {
        for (path, want) in [(sys::SYSCTL_LO_ACCEPT_LOCAL, "1"), (sys::SYSCTL_LO_RP_FILTER, "0")] {
            match sys::read_sysctl(path) {
                Some(cur) if cur != want => {
                    log!("{path} was reset to {cur}; setting {want} again");
                    match sys::write_sysctl(path, want) {
                        Ok(()) => {
                            self.st.sysctl_saved.entry(path.to_string()).or_insert(cur);
                        }
                        Err(e) => log!("setting {path}: {e}"),
                    }
                }
                _ => {}
            }
        }
        if sys::read_sysctl(sys::SYSCTL_ALL_RP_FILTER).as_deref() == Some("1") {
            log!("{} was set to 1 (strict); setting 2 again", sys::SYSCTL_ALL_RP_FILTER);
            match sys::write_sysctl(sys::SYSCTL_ALL_RP_FILTER, "2") {
                Ok(()) => {
                    self.st.sysctl_saved.entry(sys::SYSCTL_ALL_RP_FILTER.to_string()).or_insert("1".into());
                }
                Err(e) => log!("setting {}: {e}", sys::SYSCTL_ALL_RP_FILTER),
            }
        }
    }
}

/// How a run of the data plane ended.
pub(crate) enum UpEnd {
    /// stopped on request (everything removed)
    Stopped,
    /// torn down to start again with these options (a restarting reload, a stale episode)
    Restart(Box<Opts>, &'static str),
}

/// The `cgroup` feature line (cgroup plane only): its programs loaded and every hook attached.
pub(crate) fn cgroup_state(r: &Ready, attached: bool) -> String {
    match (r, attached) {
        (Ready::Ok, true) => "active".into(),
        (Ready::Ok, false) => "failed: the cgroup hooks are not attached (local traffic is not steered)".into(),
        (Ready::Failed(e), _) => format!("failed: {e}"),
        (Ready::Off, _) => "off".into(),
    }
}

/// Load the programs with the direct tables filled from `o`: the bypass list plus the CN networks
/// (`direct-cn`). When that fails while CN networks are in, they are left out (a warning) and the
/// programs are loaded again without them, so the CN lists never keep the data plane down.
pub(crate) fn new_steer(o: &mut Opts, lo: u32) -> Result<Steer, Fail> {
    match Steer::new(o.bpf_config(lo), &o.direct4_tagged(), &o.direct6_tagged(), o.tc_prio, o.wants()) {
        Err(e) if o.has_cn() => {
            log!("WARNING: direct-cn: loading with the CN networks failed ({}); loading without them", e.msg());
            o.drop_cn();
            Steer::new(o.bpf_config(lo), &o.direct4_tagged(), &[], o.tc_prio, o.wants())
        }
        r => r,
    }
}

pub(crate) fn up(
    mut o: Opts,
    ready: &mut dyn FnMut(Result<&State, &Fail>),
    ctl: &crate::worker::Ctl,
) -> Result<UpEnd, Fail> {
    require_root()?;
    if let Some(old) = State::load(&o.run_dir) {
        if old.pid != std::process::id() && sys::pid_is_kited(old.pid) {
            return Err(Fail::Already(format!("already running (pid {})", old.pid)));
        }
        log!("cleaning up after a previous run that did not exit cleanly (pid {})", old.pid);
        cleanup(&old, &o.run_dir);
    } else {
        // filters (and the fake IPv6 dummy link) left by a run whose state file is gone
        cleanup(&State { fake6: Some(fake6::orphan_record()), ..Default::default() }, &o.run_dir);
    }
    let (tcp_l, udp_l) = sys::listening(o.port);
    if !tcp_l && !o.allow_no_listener {
        return Err(Fail::NoListener(format!(
            "nothing listens on TCP port {} (start the core first, or pass --allow-no-listener)",
            o.port
        )));
    }
    if o.udp && !udp_l {
        log!("WARNING: no UDP socket on port {}; UDP will get ICMP port unreachable", o.port);
    }

    // cgroup plane: its cgroup v2 directory first; no capability, no start (no fallback to tc)
    let cg_path = if o.cgroup {
        let p = crate::cgroup::resolve(o.cgroup_path.as_deref()).map_err(Fail::Unsupported)?;
        log!("local plane: cgroup (experimental), hooks on {}", p.display());
        Some(p)
    } else {
        None
    };
    let mut n = nl()?;
    let lo = lo_ifindex(&mut n)?;
    let steer = new_steer(&mut o, lo)?;
    let bypass = o.bypass_all();
    {
        let c = &steer.choice;
        log!(
            "eBPF programs loaded and verified; attaching {} / {} / {}{}",
            c.egress_eth,
            c.egress_rawip,
            c.lo,
            c.dn.map(|(e, r)| format!(" / {e} / {r}")).unwrap_or_default()
        );
        for (name, r) in [("per-app selection", &c.uid), ("IPv6", &c.v6), ("hotspot/USB tethering", &c.shared)] {
            if let Ready::Failed(e) = r {
                log!("WARNING: {name} is OFF: its eBPF program was rejected ({e}); the rest of the data plane runs");
            }
        }
        if let Ready::Failed(e) = &c.shared6 {
            log!("WARNING: hotspot clients' IPv6 is not taken: program rejected ({e})");
        }
    }
    let st = State {
        version: VERSION.into(),
        pid: std::process::id(),
        started_unix: sys::now_unix(),
        proxy_ip: o.proxy_ip.to_string(),
        port: o.port,
        core_mark: o.core_mark,
        steer_mark: o.steer_mark,
        table: o.table,
        rule_pref: o.rule_pref,
        tc_prio: o.tc_prio,
        ifaces_mode: o.ifaces.describe(),
        tcp: o.tcp,
        udp: o.udp,
        skip_dns: !o.steer_dns,
        bypass: bypass.iter().map(|c| c.to_string()).collect(),
        lo_ifindex: lo,
        pin_dir: o.pin_dir.display().to_string(),
        shared_patterns: o.shared.clone(),
        ..Default::default()
    };
    let mut r = Runner::new(o.clone(), st, steer);
    r.save();

    let res = (|| -> Result<Outcome, Fail> {
        match r.steer.pin(&r.o.pin_dir) {
            Ok(()) => r.st.pinned = true,
            Err(e) => log!("WARNING: pinning maps failed ({e}); 'status' will not show counters"),
        }
        r.setup_routing()?;
        r.st.lo_clsact_created = steer::ensure_clsact(lo)?;
        r.save();
        // lo ingress is required: without it no steered packet reaches the core
        r.steer.attach_lo(lo)?;
        // the cgroup plane decides sockets in its hooks: required as well
        if let Some(p) = &cg_path {
            r.steer.attach_cgroup(p)?;
        }
        let mut n = nl()?;
        let addrs = n.addrs4().map_err(|e| Fail::Error(format!("listing addresses: {e}")))?;
        // the phone's own addresses first, so replies to apps are never taken for new flows
        let local: BTreeSet<Ipv4Addr> = addrs.iter().map(|(_, a)| *a).collect();
        r.steer.set_local(&local)?;
        // Uplinks are attached by resync, at start as after a network switch: one that fails
        // (another filter at our tc priority, a device in the middle of a switch) is reported
        // (status STALE, "stale" event -> run/last_error) and retried with backoff instead of
        // failing the whole data plane. (`check` refuses up front when another tc program holds
        // our priority on the default network's interface.)
        Ok(r.resync())
    })();
    let first = match res {
        Ok(x) => x,
        Err(e) => {
            r.steer.detach_all();
            let st = r.st.clone();
            drop(r);
            cleanup(&st, &o.run_dir);
            return Err(e);
        }
    };
    log!(
        "up: proxy {}:{} core-mark {:#x} steer-mark {:#x} uplinks {:?}",
        o.proxy_ip,
        o.port,
        o.core_mark,
        o.steer_mark,
        r.steer.attached_names()
    );
    ready(Ok(&r.st));
    emit(
        o.json,
        json!({
            "event": "ready", "pid": r.st.pid, "ifaces": r.steer.attached_names(), "missing": r.missing_json(),
            "shared": r.steer.downstream_names(), "features": r.st.features,
        }),
    );
    let end = event_loop(&mut r, first, ctl);
    let res = match end {
        LoopEnd::Stale(why) => {
            // kited exited with status 9 here for its supervisor; the crate starts again itself
            log!("still not steered {}s after the rebuild: {why}; starting the data plane again", o.stale_exit);
            emit(
                o.json,
                json!({"event": "error", "code": exit::STALE, "message": format!("not steered for {}s: {why}", o.stale_exit)}),
            );
            UpEnd::Restart(Box::new(Opts { allow_no_listener: true, ..r.o.clone() }), "stale")
        }
        LoopEnd::Restart(n) => UpEnd::Restart(n, "reload"),
        LoopEnd::Signal | LoopEnd::Error => UpEnd::Stopped,
    };
    log!("shutting down");
    r.steer.detach_all();
    let st = r.st.clone();
    drop(r);
    cleanup(&st, &o.run_dir);
    if matches!(res, UpEnd::Stopped) {
        emit(o.json, json!({"event": "down"}));
    }
    log!("down");
    Ok(res)
}

/// Quiet time after a netlink event before resyncing.
pub(crate) const RESYNC_DEBOUNCE: Duration = Duration::from_millis(700);
/// Longest a resync waits after the first event of a burst, however many events follow.
pub(crate) const RESYNC_MAX_DELAY: Duration = Duration::from_secs(2);
/// Resync without any event this often (catches missed events; logs only changes).
pub(crate) const PERIODIC_RESYNC: Duration = Duration::from_secs(15);
/// tc events arriving this soon after kited's own attach/detach are its own echo: ignored.
pub(crate) const OWN_EVENT_QUIET: Duration = Duration::from_millis(1500);
/// A wanted uplink or lo without its filter this long (despite the retries): rebuild in process.
pub(crate) const REBUILD_AFTER: Duration = Duration::from_secs(30);
/// kited.log size at which kited asks the supervisor to trim it (`log_big` event).
pub(crate) const LOG_CAP: u64 = 512 * 1024;

/// Retry delay after `streak` resyncs in a row that failed or had to repair something:
/// 1, 2, 4, 8, 16, 30 s.
pub(crate) fn backoff(streak: u32) -> Duration {
    if streak == 0 {
        return Duration::ZERO;
    }
    Duration::from_secs((1u64 << (streak - 1).min(5)).min(30))
}

/// Retry/backoff bookkeeping of the event loop.
#[derive(Debug)]
pub(crate) struct Pace {
    /// resyncs in a row that failed or changed something (reset by a quiet, healthy one)
    pub(crate) streak: u32,
    /// earliest time the next event-triggered resync may run (damps fights over a filter)
    pub(crate) not_before: Instant,
    /// retry while something wanted is missing
    pub(crate) retry_at: Option<Instant>,
    /// ignore tc-only netlink batches until then (our own attach/detach)
    pub(crate) quiet_until: Instant,
}

impl Pace {
    pub(crate) fn new(now: Instant) -> Self {
        Pace { streak: 0, not_before: now, retry_at: None, quiet_until: now }
    }

    pub(crate) fn after(&mut self, out: Outcome, now: Instant) {
        if out.tc_changes > 0 {
            self.quiet_until = now + OWN_EVENT_QUIET;
        }
        if out.healthy && out.tc_changes == 0 {
            self.streak = 0;
        } else {
            self.streak = (self.streak + 1).min(16);
        }
        // a normal network switch (one resync with changes) adds no delay; repeated repairs do
        self.not_before = now + if self.streak >= 2 { backoff(self.streak - 1) } else { Duration::ZERO };
        self.retry_at = if out.healthy { None } else { Some(now + backoff(self.streak.max(1))) };
    }

    /// Should a batch of netlink events trigger a resync?
    pub(crate) fn wants_events(&self, d: &netlink::Drained, now: Instant) -> bool {
        d.msgs > 0 && (d.other || now >= self.quiet_until)
    }
}

pub(crate) enum LoopEnd {
    Signal,
    /// a reload that needs the programs loaded again
    Restart(Box<Opts>),
    Stale(String),
    Error,
}

/// Block on signals and rtnetlink events; resync 700 ms after the last event of a burst (at most
/// 2 s after its first event), every 15 s regardless, and with backoff (1 s .. 30 s) while a
/// wanted uplink or lo has no filter. tc events caused by kited's own attach/detach are ignored.
pub(crate) fn event_loop(r: &mut Runner, first: Outcome, ctl: &crate::worker::Ctl) -> LoopEnd {
    let sfd = ctl.fd();
    let ev = match Nl::events(r.o.v6) {
        Ok(e) => Some(e),
        Err(e) => {
            log!("WARNING: cannot watch netlink events ({e}); uplink changes are picked up every 15 s only");
            None
        }
    };
    let stale_exit = (r.o.stale_exit > 0).then(|| Duration::from_secs(r.o.stale_exit));
    let mut pace = Pace::new(Instant::now());
    pace.after(first, Instant::now());
    let mut deadline: Option<Instant> = None;
    // first event of the current burst: a steady trickle of events (Wi-Fi scan results arrive as
    // link events) must not postpone the resync forever
    let mut burst: Option<Instant> = None;
    let mut next_periodic = Instant::now() + PERIODIC_RESYNC;
    let mut log_big_sent: Option<Instant> = None;
    loop {
        let now = Instant::now();
        // A problem that outlasted the backoff retries: first rebuild in process (fresh aya
        // objects), then, if it is still there, exit 9 for the supervisor (`--stale-exit`).
        match r.stale_since {
            None => r.rebuilt = false,
            Some(since) if !r.rebuilt && now.duration_since(since) >= REBUILD_AFTER => {
                r.rebuilt = true;
                let out = r.rebuild();
                pace.after(out, Instant::now());
                if r.stale_since.is_some() {
                    // a fresh period before giving up
                    r.stale_since = Some(Instant::now());
                }
                continue;
            }
            Some(since) => {
                if stale_exit.is_some_and(|l| r.rebuilt && now.duration_since(since) >= l) {
                    return LoopEnd::Stale(r.problem());
                }
            }
        }
        let due = |t: Option<Instant>| t.is_some_and(|t| now >= t);
        if due(deadline) || due(pace.retry_at) || (deadline.is_none() && now >= next_periodic) {
            if !due(deadline) && !due(pace.retry_at) {
                // periodic: also the moment to look at the log size
                if log_big_sent.is_none_or(|t| now.duration_since(t) > Duration::from_secs(60)) {
                    crate::sink::trim_log(LOG_CAP);
                    log_big_sent = Some(now);
                }
            }
            deadline = None;
            burst = None;
            let out = r.resync();
            pace.after(out, Instant::now());
            next_periodic = Instant::now() + PERIODIC_RESYNC;
            // our own attach/detach just queued tc events: read them now, inside the quiet window
            if let Some(e) = &ev {
                let d = e.drain();
                if pace.wants_events(&d, Instant::now()) {
                    let n = Instant::now();
                    burst = Some(n);
                    deadline = Some((n + RESYNC_DEBOUNCE).max(pace.not_before));
                }
            }
            continue;
        }
        let mut fds = vec![libc::pollfd { fd: sfd, events: libc::POLLIN, revents: 0 }];
        if let Some(e) = &ev {
            fds.push(libc::pollfd { fd: e.raw_fd(), events: libc::POLLIN, revents: 0 });
        }
        let mut wake = next_periodic;
        let stale_wake =
            r.stale_since.and_then(|s| if !r.rebuilt { Some(s + REBUILD_AFTER) } else { stale_exit.map(|l| s + l) });
        for t in [deadline, pace.retry_at, stale_wake].into_iter().flatten() {
            wake = wake.min(t);
        }
        let timeout = wake.saturating_duration_since(now).as_millis().min(i32::MAX as u128) as i32;
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            log!("poll: {}", std::io::Error::last_os_error());
            return LoopEnd::Error;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let mut resync = false;
            for m in ctl.take() {
                match m {
                    crate::worker::Msg::Stop => {
                        log!("stop requested");
                        return LoopEnd::Signal;
                    }
                    crate::worker::Msg::Resync => resync = true,
                    crate::worker::Msg::Reload(n) => {
                        if r.o.needs_restart(&n) {
                            log!("reload: the programs are loaded again");
                            return LoopEnd::Restart(n);
                        }
                        log!("reload: applied in place");
                        r.apply_in_place(*n);
                        resync = true;
                    }
                }
            }
            if resync {
                let out = r.resync();
                pace.after(out, Instant::now());
            }
            continue;
        }
        if fds.len() > 1 && fds[1].revents & libc::POLLIN != 0 {
            let d = ev.as_ref().map(|e| e.drain()).unwrap_or_default();
            let now = Instant::now();
            // an interface just came up that has no filter yet: attach right away (no debounce),
            // so its first packets are already steered
            let new_up = d.up_links.iter().any(|i| !r.steer.attached().iter().any(|a| a.ifindex == *i));
            if pace.wants_events(&d, now) {
                let first = *burst.get_or_insert(now);
                let wait = if new_up { now } else { (now + RESYNC_DEBOUNCE).min(first + RESYNC_MAX_DELAY) };
                deadline = Some(wait.max(pace.not_before));
            }
        }
    }
}
