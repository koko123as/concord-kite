//! Command line: usage text, options and their parsing.
//! (split out of main.rs in r8-fix30; moved unchanged)
use super::*;

pub(crate) const USAGE: &str = "\
usage: kited-ebpf <command> [options]

commands:
  up       attach steering and stay in the foreground (or --daemon); SIGTERM/SIGINT = clean down
  down     stop a running instance and remove everything kited added (idempotent)
  status   show state and counters (--json for machines)
  probe    check that this kernel/device can run kited (--json)
  version  print the version

common options:
  --run-dir DIR       state/log dir (default /data/adb/kited, or /run/kited off Android)
  --pin-dir DIR       bpffs dir for pinned maps (default /sys/fs/bpf/kited)
  --json              machine-readable output (status, probe; up prints JSON events on stdout)

up options:
  --port N            proxy tproxy port (default 7893)
  --proxy-ip A        proxy listener address (default 127.0.0.1)
  --mark M            core routing-mark bit(s) to exempt (default 0x2000000)
  --steer-mark M      fwmark bit kited uses (default 0x10000000; must not overlap the
                      module's iptables marks 0x1000000/0x4000000/0x8000000)
  --table N           routing table for the local route (default 2026)
  --rule-pref N       ip rule priority (default 7990)
  --ifaces auto|LIST  uplinks (default auto = every up interface with an IPv4 default route in
                      any routing table, v4-* (464XLAT) included; LIST = wlan0,rmnet_data0)
  --bypass-cidr LIST  extra destinations to leave alone (repeatable, comma separated)
  --no-default-bypass do not add the reserved ranges and default DNS upstreams
  --steer-dns         also steer port 53 (default: system DNS untouched)
  --no-tcp / --no-udp leave that protocol alone
  --tc-prio N         tc filter priority (default 1); refused if another filter uses it
  --allow-no-listener start even if nothing listens on --port
  --stale-exit SECS   a wanted uplink (or lo) without its filter for 30 s despite retries gets an
                      in-process rebuild; still missing SECS seconds after that: exit with status 9
                      so the supervisor restarts kited (default 0 = never exit, keep retrying)
  --uid-mode M        per-app selection: off (default) | bypass (uids in --uid-file are never
                      steered) | proxy (only uids in --uid-file are steered)
  --uid-file FILE     one uid per line (every Android user: user*100000+appId); re-read when it
                      changes (checked on every resync and on SIGHUP)
  --v6                IPv6 too (needs the core listening on [::]:PORT; uid 1000/1001/1029 stay
                      direct; 464XLAT translations are left alone)
  --fake6 ADDR        IPV6_FAKE (with --v6): create the dummy link concord6 with ADDR/128 and, in
                      the routing table of every uplink network without real global IPv6, add
                      `default dev concord6 src ADDR metric 4096`; apps' IPv6 sent there is
                      steered at concord6 egress, the rest dies in the dummy (fake6_drop).
                      Removed again on exit / down. Real interfaces are never touched.
                      ADDR: fd00:c0c0::1 (ULA: dual-stack sites go IPv4) or 2001:db8:c0c0::1
                      (apps prefer IPv6); ::, ::1, link-local, multicast, IPv4-mapped and real
                      global addresses (2000::/3 outside 2001:db8::/32) are refused
  --shared-ifaces P   hotspot / USB tethering: take clients' TCP/UDP at the ingress of interfaces
                      matching P (HOTSPOT_IFACES patterns, `ap+` = prefix; space or comma separated)
  --daemon            fork into the background once ready (log to --log)
  --log FILE          daemon log file (default <run-dir>/kited.log)
";

#[derive(Clone, Debug)]
pub(crate) struct Opts {
    pub(crate) cmd: String,
    pub(crate) run_dir: PathBuf,
    pub(crate) pin_dir: PathBuf,
    pub(crate) json: bool,
    pub(crate) port: u16,
    pub(crate) proxy_ip: Ipv4Addr,
    pub(crate) core_mark: u32,
    pub(crate) steer_mark: u32,
    pub(crate) table: u32,
    pub(crate) rule_pref: u32,
    pub(crate) ifaces: IfaceMode,
    pub(crate) bypass: Vec<Cidr4>,
    pub(crate) default_bypass: bool,
    pub(crate) steer_dns: bool,
    pub(crate) tcp: bool,
    pub(crate) udp: bool,
    pub(crate) tc_prio: u16,
    pub(crate) allow_no_listener: bool,
    pub(crate) stale_exit: u64,
    pub(crate) daemon: bool,
    pub(crate) log_file: Option<PathBuf>,
    pub(crate) uid_mode: u32,
    pub(crate) uid_file: Option<PathBuf>,
    pub(crate) v6: bool,
    pub(crate) fake6: Option<Ipv6Addr>,
    pub(crate) shared: Vec<String>,
    /// interfaces never attached (patterns, `prefix+`)
    pub(crate) exclude: Vec<String>,
    /// CN IPv4 networks for the IPv4 direct table (`direct-cn`; empty when off or left out)
    pub(crate) direct_cn4: Vec<Cidr4>,
    /// CN IPv6 networks: the IPv6 direct table (`direct-cn`; empty when off or left out)
    pub(crate) direct6: Vec<Cidr6>,
    /// uids excluded from the CN direct networks, one per line (`direct-cn-exclude-uid-file`,
    /// resolved; re-read when it changes, missing = nobody excluded)
    pub(crate) cn_exclude_file: Option<PathBuf>,
    /// `local-plane: cgroup` (experimental cgroup socket plane)
    pub(crate) cgroup: bool,
    /// `cgroup-path` (None = the cgroup2 mount)
    pub(crate) cgroup_path: Option<PathBuf>,
}

pub(crate) fn parse_u32(s: &str) -> Result<u32, String> {
    let r = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16)
    } else {
        s.parse()
    };
    r.map_err(|_| format!("bad number {s:?}"))
}

pub(crate) fn parse_args(args: &[String]) -> Result<Opts, String> {
    let default_run = if Path::new("/data/adb").is_dir() { "/data/adb/kited" } else { "/run/kited" };
    let mut o = Opts {
        cmd: String::new(),
        run_dir: default_run.into(),
        pin_dir: "/sys/fs/bpf/kited".into(),
        json: false,
        port: 7893,
        proxy_ip: Ipv4Addr::LOCALHOST,
        core_mark: 0x200_0000,
        steer_mark: 0x1000_0000,
        table: 2026,
        rule_pref: 7990,
        ifaces: IfaceMode::Auto,
        bypass: Vec::new(),
        default_bypass: true,
        steer_dns: false,
        tcp: true,
        udp: true,
        tc_prio: 1,
        allow_no_listener: false,
        stale_exit: 0,
        daemon: false,
        log_file: None,
        uid_mode: 0,
        uid_file: None,
        v6: false,
        fake6: None,
        shared: Vec::new(),
        exclude: Vec::new(),
        direct_cn4: Vec::new(),
        direct6: Vec::new(),
        cn_exclude_file: None,
        cgroup: false,
        cgroup_path: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "-h" | "--help" | "help" => o.cmd = "help".into(),
            "--run-dir" => o.run_dir = val(a)?.into(),
            "--pin-dir" => o.pin_dir = val(a)?.into(),
            "--json" => o.json = true,
            "--port" => o.port = val(a)?.parse().map_err(|_| "bad --port")?,
            "--proxy-ip" => o.proxy_ip = val(a)?.parse().map_err(|_| "bad --proxy-ip")?,
            "--mark" => o.core_mark = parse_u32(&val(a)?)?,
            "--steer-mark" => o.steer_mark = parse_u32(&val(a)?)?,
            "--table" => o.table = parse_u32(&val(a)?)?,
            "--rule-pref" => o.rule_pref = parse_u32(&val(a)?)?,
            "--ifaces" => o.ifaces = IfaceMode::parse(&val(a)?),
            "--bypass-cidr" => o.bypass.extend(cidr::parse_list(&val(a)?)?),
            "--no-default-bypass" => o.default_bypass = false,
            "--steer-dns" => o.steer_dns = true,
            "--no-tcp" => o.tcp = false,
            "--no-udp" => o.udp = false,
            "--tc-prio" => o.tc_prio = val(a)?.parse().map_err(|_| "bad --tc-prio")?,
            "--allow-no-listener" => o.allow_no_listener = true,
            "--stale-exit" => o.stale_exit = val(a)?.parse().map_err(|_| "bad --stale-exit")?,
            "--daemon" => o.daemon = true,
            "--log" => o.log_file = Some(val(a)?.into()),
            "--uid-mode" => {
                o.uid_mode = match val(a)?.as_str() {
                    "off" | "" => 0,
                    "bypass" => UID_MODE_BYPASS,
                    "proxy" => UID_MODE_PROXY,
                    m => return Err(format!("bad --uid-mode {m:?} (off|bypass|proxy)")),
                }
            }
            "--uid-file" => o.uid_file = Some(val(a)?.into()),
            "--v6" => o.v6 = true,
            "--fake6" => {
                let v = val(a)?;
                let ip: Ipv6Addr = v.parse().map_err(|_| format!("bad --fake6 {v:?} (an IPv6 address)"))?;
                crate::fake6::fake_addr_ok(&ip).map_err(|why| format!("bad --fake6 {v}: {why}"))?;
                o.fake6 = Some(ip);
            }
            "--shared-ifaces" => {
                o.shared = val(a)?
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect()
            }
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s if o.cmd.is_empty() => o.cmd = s.to_string(),
            s => return Err(format!("unexpected argument {s}")),
        }
    }
    if o.steer_mark == 0 || o.steer_mark & o.core_mark != 0 {
        return Err("--steer-mark must be non-zero and not overlap --mark".into());
    }
    if o.tc_prio == 0 {
        return Err("--tc-prio must be >= 1".into());
    }
    if matches!(&o.ifaces, IfaceMode::List(v) if v.is_empty()) {
        return Err("--ifaces list is empty".into());
    }
    if o.uid_mode != 0 && o.uid_file.is_none() {
        return Err("--uid-mode needs --uid-file".into());
    }
    Ok(o)
}

impl Opts {
    pub(crate) fn bypass_all(&self) -> Vec<Cidr4> {
        let mut v = Vec::new();
        if self.default_bypass {
            for s in cidr::DEFAULT_BYPASS.iter().chain(cidr::DEFAULT_DNS_UPSTREAMS) {
                v.push(Cidr4::parse(s).expect("built-in CIDR"));
            }
        }
        v.extend(self.bypass.iter().copied());
        v.sort_by_key(|c| (u32::from(c.addr), c.len));
        v.dedup();
        v
    }

    /// The IPv4 direct table: `bypass_all` plus the CN networks.
    pub(crate) fn direct4(&self) -> Vec<Cidr4> {
        let mut v = self.bypass_all();
        if !self.direct_cn4.is_empty() {
            v.extend(self.direct_cn4.iter().copied());
            v.sort_by_key(|c| (u32::from(c.addr), c.len));
            v.dedup();
        }
        v
    }

    /// The IPv4 direct trie's entries, each with why it is direct (`bypass_all` always, the CN
    /// networks as CN-only unless inside a bypass entry; see cnx.rs).
    pub(crate) fn direct4_tagged(&self) -> Vec<(Cidr4, u8)> {
        crate::cnx::tag4(&self.bypass_all(), &self.direct_cn4)
    }

    /// The IPv6 direct trie's entries (all CN networks).
    pub(crate) fn direct6_tagged(&self) -> Vec<(Cidr6, u8)> {
        crate::cnx::tag6(&[], &self.direct6)
    }

    /// Going from `self` to `n` writes a new generation of the direct tables (either family).
    pub(crate) fn direct_changed(&self, n: &Opts) -> bool {
        self.direct6_tagged() != n.direct6_tagged() || self.direct4_tagged() != n.direct4_tagged()
    }

    /// CN networks in the direct tables.
    pub(crate) fn has_cn(&self) -> bool {
        !self.direct_cn4.is_empty() || !self.direct6.is_empty()
    }

    /// Leave the CN networks out (the kernel refused them): IPv4 keeps `bypass_all`, IPv6 is empty.
    pub(crate) fn drop_cn(&mut self) {
        self.direct_cn4.clear();
        self.direct6.clear();
    }

    /// Take the CN networks of `cn` (see `Config::direct_cn_lists`), or leave them out with a
    /// warning when they could not be read or do not fit the tables (1<<17 per family).
    /// Returns the warning, if any.
    pub(crate) fn set_cn(&mut self, cn: crate::config::DirectCn) -> Option<String> {
        self.drop_cn();
        if let Some(w) = cn.warning {
            return Some(format!("{w}; CN networks are not direct (the direct tables keep the bypass list only)"));
        }
        self.direct_cn4 = cn.v4;
        self.direct6 = cn.v6;
        if let Err(e) = crate::steer::direct_fits(self.direct4_tagged().len(), self.direct6_tagged().len()) {
            self.drop_cn();
            return Some(format!(
                "ebpf.direct-cn: {e}; CN networks are not direct (the direct tables keep the bypass list only)"
            ));
        }
        None
    }

    /// One line for the log: how many CN networks go direct.
    pub(crate) fn cn_summary(&self) -> String {
        format!("{} IPv4 / {} IPv6 CN networks go direct", self.direct_cn4.len(), self.direct6.len())
    }

    pub(crate) fn bpf_config(&self, lo_ifindex: u32) -> BpfConfig {
        let mut flags = 0;
        if !self.steer_dns {
            flags |= FLAG_SKIP_DNS;
        }
        if self.tcp {
            flags |= FLAG_TCP;
        }
        if self.udp {
            flags |= FLAG_UDP;
        }
        BpfConfig {
            enabled: 1,
            lo_ifindex,
            core_mark_mask: self.core_mark,
            steer_mark: self.steer_mark,
            proxy_ip_be: u32::from_ne_bytes(self.proxy_ip.octets()),
            proxy_port_be: self.port.to_be(),
            flags,
            // switched on by the runner once each feature is attached and usable
            features: 0,
            uid_mode: self.uid_mode,
            proxy_ip6: words6(Ipv6Addr::LOCALHOST),
            fake6: self.fake6.filter(|_| self.v6).map(words6).unwrap_or([0; 4]),
        }
    }

    pub(crate) fn wants(&self) -> Wants {
        Wants { uid: self.uid_mode != 0, v6: self.v6, shared: !self.shared.is_empty(), cgroup: self.cgroup }
    }
}

impl Opts {
    /// The options of a `kited up` run for the `ebpf:` section. `uid_file` is the file the
    /// worker wrote the inline uid list to (merged with `uid-file`), if any.
    pub(crate) fn from_config(c: &crate::config::Config, uid_file: Option<PathBuf>) -> Result<Opts, String> {
        use crate::config::{Ifaces, UidMode};
        c.validate()?;
        let mut bypass = Vec::new();
        for s in &c.bypass_cidr {
            bypass.push(Cidr4::parse(s)?);
        }
        let mut o = Opts {
            cmd: "up".into(),
            run_dir: c.run_dir(),
            pin_dir: c.pin_dir.clone(),
            json: true,
            port: c.port_or(None),
            proxy_ip: c.proxy_ip,
            core_mark: c.mark,
            steer_mark: c.steer_mark,
            table: c.table,
            rule_pref: c.rule_pref,
            ifaces: match &c.ifaces {
                Ifaces::Auto => IfaceMode::Auto,
                Ifaces::List(v) => IfaceMode::List(v.clone()),
            },
            bypass,
            default_bypass: c.default_bypass,
            steer_dns: c.steer_dns,
            tcp: c.tcp,
            udp: c.udp,
            tc_prio: c.tc_prio,
            allow_no_listener: c.allow_no_listener,
            stale_exit: c.stale_exit,
            daemon: false,
            log_file: c.log_file.clone(),
            uid_mode: match c.uid_mode {
                UidMode::Off => 0,
                UidMode::Bypass => UID_MODE_BYPASS,
                UidMode::Proxy => UID_MODE_PROXY,
            },
            uid_file: if c.uid_mode == UidMode::Off { None } else { uid_file.or_else(|| c.uid_file.clone()) },
            v6: c.v6,
            fake6: c.fake6,
            shared: c.shared_ifaces.clone(),
            exclude: c.exclude_ifaces.clone(),
            direct_cn4: Vec::new(),
            direct6: Vec::new(),
            cn_exclude_file: c
                .direct_cn_exclude_uid_file
                .as_deref()
                .filter(|f| !f.as_os_str().is_empty())
                .map(|f| crate::config::resolve_in(&crate::config::direct_base(), f)),
            cgroup: c.local_plane == crate::config::LocalPlane::Cgroup,
            cgroup_path: c.cgroup_path.clone(),
        };
        if c.direct_cn {
            // a missing or bad file never fails the data plane: the CN networks are left out
            match o.set_cn(c.direct_cn_lists(&crate::config::direct_base())) {
                Some(w) => crate::log!("WARNING: {w}"),
                None => crate::log!("direct-cn: {}", o.cn_summary()),
            }
        }
        Ok(o)
    }

    /// Going from `self` to `n` needs the programs loaded again (see `Config::needs_restart`).
    pub(crate) fn needs_restart(&self, n: &Opts) -> bool {
        let key = |o: &Opts| {
            (
                (o.port, o.proxy_ip, o.core_mark, o.steer_mark, o.table, o.rule_pref, o.tc_prio),
                (o.uid_mode, o.v6, o.fake6, o.shared.is_empty(), o.run_dir.clone(), o.pin_dir.clone()),
            )
        };
        key(self) != key(n) || (self.cgroup, &self.cgroup_path) != (n.cgroup, &n.cgroup_path)
    }
}
