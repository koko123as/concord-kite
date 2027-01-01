//! Wi-Fi policy (settings.ini WIFI_POLICY_ENABLED / WIFI_POLICY_MODE / WIFI_BLACKLIST /
//! WIFI_WHITELIST / WIFI_PROXY_ON_NON_WIFI): docs/ebpf-config.md §12.4, after NetProxy
//! `docs/guide/wifi-policy.md` and `ARCHITECTURE.md`「出站模式与网络策略」.
//!
//! - Only while WIFI_POLICY_ENABLED=1 concordd listens to the kernel's rtnetlink (link, address,
//!   route, rule) and nl80211 (mlme) events; no polling, no `cmd` / `dumpsys` fallback. Reading
//!   kernel state is not running `ip` / `iptables` / `tc` (§12.5).
//! - It judges the actual default uplink: the table of Android's default-network rule (fwmark
//!   0/0xffff, the lowest priority) or the main table elsewhere, and that table's default route's
//!   interface. A Wi-Fi station uplink: its SSID (nl80211); blacklist hit, or whitelist miss → the
//!   actual mode becomes `direct`; else the default mode. Not a Wi-Fi (mobile data, Ethernet):
//!   WIFI_PROXY_ON_NON_WIFI=1 → default mode, 0 → direct. The hotspot is never the uplink. An
//!   unknown network (no default route, a station whose SSID cannot be read) keeps what it was;
//!   unknown at start counts as the default mode. An empty blacklist sends no Wi-Fi direct, an
//!   empty whitelist every Wi-Fi. SSIDs match exactly (case and spaces count).
//! - A change goes through mode.rs (§12.3): direct takes the eBPF DNS off for that time (a
//!   regeneration and reload only when that changes the listener), leaving restores the default
//!   mode and the saved DNS preferences. The core keeps running; no node is picked.
//! - SSIDs are masked in the log (status shows them to the panel, which needs them for the lists).
use std::sync::OnceLock;
use std::time::Duration;

use crate::mode::{self, State};
use crate::settings::Ini;
use crate::util::{json_str, Paths};

// ------------------------------------------------------------------ the lists

/// The setting split into names: separated by spaces; a name with spaces in it is written
/// between single quotes (`Home 'My Cafe 5G' 家里`, findings F2-3). A quote opens a name only at
/// the start of a word and closes it only before a space or the end, so an apostrophe inside a
/// name (`Bob's`) is kept as it is and `'Bob's iPhone'` is one name. Err: a quote left open.
/// (Empty names `''` are dropped.)
pub fn parse_ssids(raw: &str) -> Result<Vec<String>, String> {
    let c: Vec<char> = raw.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
            continue;
        }
        let name: String;
        if c[i] == '\'' {
            // quoted: up to a quote followed by a space or the end
            let start = i + 1;
            let mut j = start;
            loop {
                if j >= c.len() {
                    return Err(c[i..].iter().collect());
                }
                if c[j] == '\'' && (j + 1 == c.len() || c[j + 1].is_whitespace()) {
                    break;
                }
                j += 1;
            }
            name = c[start..j].iter().collect();
            i = j + 1;
        } else {
            let start = i;
            while i < c.len() && !c[i].is_whitespace() {
                i += 1;
            }
            name = c[start..i].iter().collect();
        }
        if !name.is_empty() {
            out.push(name);
        }
    }
    Ok(out)
}

/// The SSIDs of the setting (see `parse_ssids`; duplicates dropped, order kept). A quote left
/// open (which `validate` refuses) takes the rest as one name.
pub fn ssid_list(raw: &str) -> Vec<String> {
    let names = parse_ssids(raw).unwrap_or_else(|open| {
        let head = &raw[..raw.len() - open.len()];
        let mut v = parse_ssids(head).unwrap_or_default();
        let rest = open.trim_start_matches('\'');
        if !rest.is_empty() {
            v.push(rest.to_string());
        }
        v
    });
    let mut v: Vec<String> = Vec::new();
    for s in names {
        if !v.contains(&s) {
            v.push(s);
        }
    }
    v
}

/// The names written back the way the setting takes them (a name with a space quoted): one
/// string that changes whenever the list does (the state file's `list`, the log).
pub fn ssid_join(list: &[String]) -> String {
    let q: Vec<String> =
        list.iter().map(|s| if s.chars().any(char::is_whitespace) { format!("'{s}'") } else { s.clone() }).collect();
    q.join(" ")
}

/// The setting's own check (settings.def kind `ssids`): it is written into settings.ini between
/// double quotes, so no double quote, backtick, `$`, backslash or control character; names are
/// split by `parse_ssids` (a name with spaces between single quotes) and each is at most 32
/// bytes.
pub fn validate(k: &str, v: &str) -> Result<(), String> {
    if v.chars().any(|c| c.is_control() || "\"`$\\".contains(c)) {
        return Err(format!("{k} 含不允许的字符（引号、反引号、$、反斜杠或控制字符）"));
    }
    if v.len() > 1024 {
        return Err(format!("{k} 太长（最多 1024 字节）"));
    }
    let names =
        parse_ssids(v).map_err(|open| format!("{k} 里的单引号没有闭合：{open}（含空格的名称写成 'My Wi-Fi'）"))?;
    if let Some(s) = names.iter().find(|s| s.len() > 32) {
        return Err(format!("{k} 里的「{s}」超过 32 字节，不是有效的 Wi-Fi 名称"));
    }
    Ok(())
}

/// What one look at the network found
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    /// a default uplink was found (false: no default route / unreadable, the state is kept)
    pub known: bool,
    /// it is a Wi-Fi station interface
    pub wifi: bool,
    pub iface: String,
    /// the station's SSID (None on Wi-Fi: not readable)
    pub ssid: Option<String>,
    pub note: String,
}

/// The settings the decision reads
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    pub enabled: bool,
    pub whitelist: bool,
    pub blacklist_names: Vec<String>,
    pub whitelist_names: Vec<String>,
    pub proxy_on_non_wifi: bool,
}

impl Policy {
    pub fn from_ini(ini: &Ini) -> Policy {
        let d = |k: &str, dv: &str| {
            let v = ini.get(k);
            if ini.raw(k).is_some() && !v.is_empty() {
                v
            } else {
                dv.to_string()
            }
        };
        Policy {
            enabled: d("WIFI_POLICY_ENABLED", "0") == "1",
            whitelist: d("WIFI_POLICY_MODE", "blacklist") == "whitelist",
            blacklist_names: ssid_list(&ini.get("WIFI_BLACKLIST")),
            whitelist_names: ssid_list(&ini.get("WIFI_WHITELIST")),
            proxy_on_non_wifi: d("WIFI_PROXY_ON_NON_WIFI", "1") == "1",
        }
    }
}

/// The decision (§12.4): Some(true) = actual mode direct, Some(false) = default mode, None = keep
/// (unknown network). Only meaningful while the policy is on.
pub fn decide(pol: &Policy, seen: &Seen) -> Option<bool> {
    if !pol.enabled {
        return Some(false);
    }
    if !seen.known {
        return None;
    }
    if !seen.wifi {
        return Some(!pol.proxy_on_non_wifi);
    }
    let ssid = seen.ssid.as_ref()?;
    Some(if pol.whitelist {
        !pol.whitelist_names.iter().any(|n| n == ssid)
    } else {
        pol.blacklist_names.iter().any(|n| n == ssid)
    })
}

/// An SSID for the log: first character, then its length
pub fn mask_ssid(s: &str) -> String {
    let first: String = s.chars().take(1).collect();
    format!("{first}…({} 字节)", s.len())
}

/// A Wi-Fi (802.11 station) interface: it has a phy in sysfs, or is named like one (wlan*).
pub fn wireless(name: &str) -> bool {
    let sys = std::path::Path::new("/sys/class/net").join(name);
    name.starts_with("wlan") || sys.join("phy80211").exists() || sys.join("wireless").exists()
}

/// Look at the network now: the default uplink (rtnl) and, for a Wi-Fi station, its SSID.
pub fn observe() -> Seen {
    let Some(iface) = rtnl::default_uplink() else {
        return Seen {
            note: "没有找到默认上联网络（网络暂时未知），保持当前模式".into(), ..Seen::default()
        };
    };
    if !wireless(&iface) {
        return Seen { known: true, iface, ..Seen::default() };
    }
    match nl80211::ssid(&iface) {
        Some(s) => Seen { known: true, wifi: true, iface, ssid: Some(s), note: String::new() },
        None => Seen {
            known: true,
            wifi: true,
            note: format!("读不到 {iface} 的 Wi-Fi 名称（nl80211 没有给出），保持当前模式"),
            iface,
            ssid: None,
        },
    }
}

// ------------------------------------------------------------------ the daemon's thread

static WAKE_FD: OnceLock<i32> = OnceLock::new();

/// Settings changed (WIFI_*) or the policy should look again now
pub fn wake() {
    if let Some(fd) = WAKE_FD.get() {
        let one: u64 = 1;
        unsafe { libc::write(*fd, &one as *const u64 as *const libc::c_void, 8) };
    }
}

fn drain(fd: i32) {
    let mut b = [0u8; 16384];
    loop {
        let n = unsafe { libc::recv(fd, b.as_mut_ptr() as *mut libc::c_void, b.len(), libc::MSG_DONTWAIT) };
        if n <= 0 {
            break;
        }
    }
}

fn read_wake(fd: i32) {
    let mut v: u64 = 0;
    unsafe { libc::read(fd, &mut v as *mut u64 as *mut libc::c_void, 8) };
}

/// poll the fds (negative ones skipped); the readable ones
fn wait(fds: &[i32], ms: i32) -> Vec<bool> {
    let mut p: Vec<libc::pollfd> =
        fds.iter().map(|&fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 }).collect();
    let r = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, ms) };
    if r <= 0 {
        return vec![false; fds.len()];
    }
    p.iter().map(|x| x.revents & libc::POLLIN != 0).collect()
}

/// Apply what the policy decided now (takes the state lock). `first`: the first look since the
/// daemon started (an unknown network then means the default mode).
pub fn evaluate(p: &Paths, first: bool) {
    let ini = Ini::load(&p.settings_ini());
    let pol = Policy::from_ini(&ini);
    let seen = if pol.enabled { observe() } else { Seen::default() };
    let want = decide(&pol, &seen).or(first.then_some(false));
    let Some(_g) = crate::util::STATE_LOCK.take(p, Duration::from_secs(60)) else {
        crate::util::log(p, "wifi-policy", "状态锁一直被占用，本次没有判定");
        return;
    };
    let mut st = State::load(&p.run);
    let before = st.clone();
    st.wifi = seen.wifi;
    st.ssid = seen.ssid.clone().unwrap_or_default();
    st.note = seen.note.clone();
    let changed = matches!(want, Some(w) if w != st.policy_direct);
    if let Some(w) = want {
        st.policy_direct = w;
    }
    if !changed {
        if st != before {
            st.save(&p.run);
        }
        return;
    }
    st.save(&p.run);
    let why = match (&seen.ssid, seen.wifi, st.policy_direct) {
        (Some(s), true, true) => format!("Wi-Fi「{}」命中策略，切到 direct", mask_ssid(s)),
        (Some(s), true, false) => format!("Wi-Fi「{}」不在策略范围，恢复默认模式", mask_ssid(s)),
        (_, false, true) if pol.enabled => "非 Wi-Fi 上联且不代理非 Wi-Fi，切到 direct".to_string(),
        _ => "恢复默认模式".to_string(),
    };
    crate::util::log(p, "wifi-policy", &why);
    let apply = || -> Result<(), String> {
        let o = crate::util::run_service(p, &["apply"], true, crate::util::Limit::Apply);
        let last = crate::util::tail_lines(o.stdout.trim_end(), 1);
        if o.code == 0 && (last.starts_with("OK") || last.starts_with("SAVED")) {
            Ok(())
        } else if o.timed_out {
            Err("生成并应用配置超时".into())
        } else {
            Err(last.splitn(2, ' ').nth(1).unwrap_or(&last).to_string())
        }
    };
    if let Err(e) = mode::switch(p, &ini, &apply) {
        let mut st = State::load(&p.run);
        st.note = format!("切换核心模式失败：{e}");
        st.save(&p.run);
    }
}

/// The policy's thread: idle (waiting for `wake`) while it is off, listening to rtnetlink and
/// nl80211 while it is on.
pub fn start(p: std::sync::Arc<Paths>) {
    let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if efd < 0 {
        crate::util::log(&p, "wifi-policy", "eventfd 失败，Wi-Fi 策略不会运行");
        return;
    }
    let _ = WAKE_FD.set(efd);
    std::thread::spawn(move || {
        let mut first = true;
        loop {
            evaluate(&p, first);
            first = false;
            let ini = Ini::load(&p.settings_ini());
            if !mode::policy_on(&ini) {
                // off: nothing to listen to until the settings change
                while !wait(&[efd], -1)[0] {}
                read_wake(efd);
                continue;
            }
            let rt = rtnl::events();
            let nl = nl80211::mlme_events();
            if rt.is_none() {
                crate::util::log(&p, "wifi-policy", "订阅 rtnetlink 失败，网络变化不会被察觉（设置变化时仍会判定）");
            }
            let fds = [efd, rt.unwrap_or(-1), nl.unwrap_or(-1)];
            loop {
                let r = wait(&fds, -1);
                if r[0] {
                    read_wake(efd);
                    break;
                }
                if r[1] || r[2] {
                    // let a burst of events settle (a connect is link + address + route + rule)
                    loop {
                        for &fd in &fds[1..] {
                            if fd >= 0 {
                                drain(fd);
                            }
                        }
                        let more = wait(&fds[1..], 800);
                        if !more.iter().any(|x| *x) {
                            break;
                        }
                    }
                    evaluate(&p, false);
                }
            }
            for fd in [rt, nl].into_iter().flatten() {
                unsafe { libc::close(fd) };
            }
        }
    });
}

/// The status API's `wifiPolicy` (docs: B3 report): enabled, mode, wifi, ssid, active,
/// defaultMode, note
pub fn status_json(p: &Paths, ini: &Ini) -> String {
    let pol = Policy::from_ini(ini);
    let st = State::load(&p.run);
    let def = mode::default_mode_for(&st, &mode::profile_mode(&p.run));
    format!(
        "{{\"enabled\":{},\"mode\":{},\"wifi\":{},\"ssid\":{},\"active\":{},\"defaultMode\":{},\"note\":{}}}",
        pol.enabled,
        json_str(if pol.whitelist { "whitelist" } else { "blacklist" }),
        pol.enabled && st.wifi,
        json_str(if pol.enabled { st.ssid.as_str() } else { "" }),
        pol.enabled && st.policy_direct,
        json_str(&def),
        json_str(if pol.enabled { st.note.as_str() } else { "" })
    )
}

// ------------------------------------------------------------------ rtnetlink

/// The default uplink from the kernel's routing rules and tables (NETLINK_ROUTE dumps; nothing is
/// changed).
pub mod rtnl {
    const RTM_NEWROUTE: u16 = 24;
    const RTM_GETROUTE: u16 = 26;
    const RTM_NEWRULE: u16 = 32;
    const RTM_GETRULE: u16 = 34;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const FRA_PRIORITY: u16 = 6;
    const FRA_FWMARK: u16 = 10;
    const FRA_TABLE: u16 = 15;
    const FRA_FWMASK: u16 = 16;
    const FRA_OIFNAME: u16 = 17;
    const FRA_UID_RANGE: u16 = 20;
    const FR_ACT_TO_TBL: u8 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_TABLE: u16 = 15;
    const RTN_UNICAST: u8 = 1;

    fn align4(n: usize) -> usize {
        (n + 3) & !3
    }

    /// (type, header bytes after nlmsghdr, attributes) of each message in a buffer
    pub fn messages(buf: &[u8], hdr: usize) -> Vec<(u16, Vec<u8>, Vec<(u16, Vec<u8>)>)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 16 <= buf.len() {
            let len = u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes(buf[i + 4..i + 6].try_into().unwrap());
            if len < 16 || i + len > buf.len() {
                break;
            }
            let m = &buf[i + 16..i + len];
            if m.len() >= hdr {
                let mut a = Vec::new();
                let mut j = hdr;
                while j + 4 <= m.len() {
                    let al = u16::from_ne_bytes([m[j], m[j + 1]]) as usize;
                    let at = u16::from_ne_bytes([m[j + 2], m[j + 3]]) & 0x3fff;
                    if al < 4 || j + al > m.len() {
                        break;
                    }
                    a.push((at, m[j + 4..j + al].to_vec()));
                    j += align4(al);
                }
                out.push((ty, m[..hdr].to_vec(), a));
            } else {
                out.push((ty, Vec::new(), Vec::new()));
            }
            i += align4(len);
        }
        out
    }

    fn u32_of(a: &[(u16, Vec<u8>)], t: u16) -> Option<u32> {
        a.iter().find(|(x, _)| *x == t).and_then(|(_, d)| d.get(..4)?.try_into().ok()).map(u32::from_ne_bytes)
    }

    /// One rule as the default-network choice needs it
    #[derive(Clone, Debug, PartialEq)]
    pub struct Rule {
        pub priority: u32,
        pub table: u32,
        pub action: u8,
        pub fwmark: u32,
        pub fwmask: u32,
        pub oif: bool,
        pub uid_range: bool,
    }

    /// Android's default network: the lowest-priority `fwmark 0x0/0xffff` rule that looks up a
    /// table (netd RULE_PRIORITY_DEFAULT_NETWORK, `from all fwmark 0x0/0xffff iif lo lookup
    /// wlan0`), no uid range (VPN), no oif; None elsewhere (then the main table)
    pub fn default_table(rules: &[Rule]) -> Option<u32> {
        rules
            .iter()
            .filter(|r| {
                r.action == FR_ACT_TO_TBL
                    && r.fwmark == 0
                    && r.fwmask == 0xffff
                    && !r.oif
                    && !r.uid_range
                    && !matches!(r.table, 0 | 253 | 254 | 255)
            })
            .min_by_key(|r| r.priority)
            .map(|r| r.table)
    }

    struct Sock(i32);
    impl Drop for Sock {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }

    fn socket() -> Option<Sock> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
        if fd < 0 {
            return None;
        }
        let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        Some(Sock(fd))
    }

    /// A dump request (`ty`, family) and every answer message until DONE
    fn dump(ty: u16, family: u8, hdr: usize) -> Option<Vec<(u16, Vec<u8>, Vec<(u16, Vec<u8>)>)>> {
        let s = socket()?;
        let mut m = Vec::with_capacity(16 + 12);
        let len = 16 + 12;
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        m.extend_from_slice(&1u32.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        let mut body = [0u8; 12];
        body[0] = family;
        m.extend_from_slice(&body);
        let r = unsafe { libc::send(s.0, m.as_ptr() as *const libc::c_void, m.len(), 0) };
        if r < 0 {
            return None;
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n = unsafe { libc::recv(s.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n <= 0 {
                return None;
            }
            for msg in messages(&buf[..n as usize], hdr) {
                match msg.0 {
                    NLMSG_DONE => return Some(out),
                    NLMSG_ERROR => return None,
                    _ => out.push(msg),
                }
            }
        }
    }

    fn rules(family: u8) -> Vec<Rule> {
        dump(RTM_GETRULE, family, 12)
            .unwrap_or_default()
            .into_iter()
            .filter(|(t, h, _)| *t == RTM_NEWRULE && h.len() == 12)
            .map(|(_, h, a)| Rule {
                priority: u32_of(&a, FRA_PRIORITY).unwrap_or(0),
                table: u32_of(&a, FRA_TABLE).unwrap_or(u32::from(h[4])),
                action: h[7],
                fwmark: u32_of(&a, FRA_FWMARK).unwrap_or(0),
                fwmask: u32_of(&a, FRA_FWMASK).unwrap_or(if u32_of(&a, FRA_FWMARK).is_some() { u32::MAX } else { 0 }),
                oif: a.iter().any(|(t, _)| *t == FRA_OIFNAME),
                uid_range: a.iter().any(|(t, _)| *t == FRA_UID_RANGE),
            })
            .collect()
    }

    /// The ifindex of `table`'s default route (dst_len 0, unicast) in one family
    fn default_route_oif(family: u8, table: u32) -> Option<u32> {
        dump(RTM_GETROUTE, family, 12)?
            .into_iter()
            .filter(|(t, h, _)| *t == RTM_NEWROUTE && h.len() == 12 && h[1] == 0 && h[7] == RTN_UNICAST)
            .find(|(_, h, a)| u32_of(a, RTA_TABLE).unwrap_or(u32::from(h[4])) == table)
            .and_then(|(_, _, a)| u32_of(&a, RTA_OIF))
    }

    fn ifname(idx: u32) -> Option<String> {
        let mut b = [0 as libc::c_char; libc::IF_NAMESIZE];
        let r = unsafe { libc::if_indextoname(idx, b.as_mut_ptr()) };
        if r.is_null() {
            return None;
        }
        Some(unsafe { std::ffi::CStr::from_ptr(b.as_ptr()) }.to_string_lossy().into_owned())
    }

    /// The interface of the default uplink, None when there is none (offline, or unreadable)
    pub fn default_uplink() -> Option<String> {
        let table = default_table(&rules(libc::AF_INET as u8))
            .or_else(|| default_table(&rules(libc::AF_INET6 as u8)))
            .unwrap_or(254);
        let idx =
            default_route_oif(libc::AF_INET as u8, table).or_else(|| default_route_oif(libc::AF_INET6 as u8, table))?;
        ifname(idx)
    }

    /// A NETLINK_ROUTE socket joined to the link, address, route and rule groups (the caller owns
    /// the fd)
    pub fn events() -> Option<i32> {
        let s = socket()?;
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // RTMGRP_LINK | IPV4_IFADDR | IPV4_ROUTE | IPV4_RULE | IPV6_IFADDR | IPV6_ROUTE
        sa.nl_groups = 0x1 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400;
        let r = unsafe {
            libc::bind(
                s.0,
                &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if r != 0 {
            return None;
        }
        // RTNLGRP_IPV6_RULE (19) has no RTMGRP_ bit
        let g: u32 = 19;
        unsafe {
            libc::setsockopt(
                s.0,
                libc::SOL_NETLINK,
                libc::NETLINK_ADD_MEMBERSHIP,
                &g as *const u32 as *const libc::c_void,
                4,
            )
        };
        let fd = s.0;
        std::mem::forget(s);
        Some(fd)
    }
}

// ------------------------------------------------------------------ nl80211 (generic netlink)

pub mod nl80211 {
    const NETLINK_GENERIC: i32 = 16;
    const GENL_ID_CTRL: u16 = 0x10;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;
    const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
    const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
    const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
    const NL80211_CMD_GET_INTERFACE: u8 = 5;
    const NL80211_ATTR_IFINDEX: u16 = 3;
    const NL80211_ATTR_IFTYPE: u16 = 5;
    const NL80211_ATTR_SSID: u16 = 52;
    const NL80211_IFTYPE_STATION: u32 = 2;
    const NLM_F_REQUEST: u16 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;

    fn align4(n: usize) -> usize {
        (n + 3) & !3
    }

    /// One attribute (type, payload), padded.
    pub fn attr(t: u16, data: &[u8], out: &mut Vec<u8>) {
        let len = 4 + data.len();
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&t.to_ne_bytes());
        out.extend_from_slice(data);
        out.resize(align4(out.len()), 0);
    }

    /// A generic netlink request: nlmsghdr + genlmsghdr + attributes.
    pub fn request(family: u16, cmd: u8, seq: u32, attrs: &[u8]) -> Vec<u8> {
        let len = 16 + 4 + attrs.len();
        let mut m = Vec::with_capacity(len);
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&family.to_ne_bytes());
        m.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        m.extend_from_slice(&seq.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&[cmd, 1, 0, 0]);
        m.extend_from_slice(attrs);
        m
    }

    /// The attributes of the first generic netlink message in `buf` (None for an error / done
    /// message or a short buffer).
    pub fn attrs(buf: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
        if buf.len() < 20 {
            return None;
        }
        let len = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        let ty = u16::from_ne_bytes(buf[4..6].try_into().ok()?);
        if ty == NLMSG_ERROR || ty == NLMSG_DONE || len < 20 || len > buf.len() {
            return None;
        }
        let mut out = Vec::new();
        let mut i = 20;
        while i + 4 <= len {
            let al = u16::from_ne_bytes(buf[i..i + 2].try_into().ok()?) as usize;
            let at = u16::from_ne_bytes(buf[i + 2..i + 4].try_into().ok()?) & 0x3fff;
            if al < 4 || i + al > len {
                break;
            }
            out.push((at, buf[i + 4..i + al].to_vec()));
            i += align4(al);
        }
        Some(out)
    }

    /// The SSID in a GET_INTERFACE answer, when the interface is a station that has one.
    pub fn ssid_of(buf: &[u8]) -> Option<String> {
        let a = attrs(buf)?;
        let ty = a.iter().find(|(t, _)| *t == NL80211_ATTR_IFTYPE).and_then(|(_, d)| d.get(..4)?.try_into().ok());
        if let Some(t) = ty.map(u32::from_ne_bytes) {
            if t != NL80211_IFTYPE_STATION && t != 8 {
                // not a station / P2P client (an AP's SSID is its own hotspot)
                return None;
            }
        }
        let d = &a.iter().find(|(t, _)| *t == NL80211_ATTR_SSID)?.1;
        if d.is_empty() {
            return None;
        }
        Some(match std::str::from_utf8(d) {
            Ok(s) => s.to_string(),
            // non-UTF-8 SSID: hex, the way Android prints it
            Err(_) => d.iter().map(|b| format!("{b:02x}")).collect(),
        })
    }

    struct Sock(i32);
    impl Drop for Sock {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }

    fn exchange(s: &Sock, msg: &[u8]) -> Option<Vec<u8>> {
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let r = unsafe {
            libc::sendto(
                s.0,
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return None;
        }
        let mut buf = vec![0u8; 16384];
        let n = unsafe { libc::recv(s.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(buf)
    }

    /// The id of a multicast group in a CTRL_CMD_GETFAMILY answer (`mlme`: connect / disconnect /
    /// roam events of every station)
    pub fn mcast_group(fam: &[u8], name: &str) -> Option<u32> {
        let groups = attrs(fam)?.into_iter().find(|(t, _)| *t == CTRL_ATTR_MCAST_GROUPS)?.1;
        for (_, g) in nested(&groups) {
            let a = nested(&g);
            let n = a.iter().find(|(t, _)| *t == CTRL_ATTR_MCAST_GRP_NAME).map(|(_, d)| d.clone())?;
            let n = String::from_utf8_lossy(&n).trim_end_matches('\0').to_string();
            if n == name {
                return a
                    .iter()
                    .find(|(t, _)| *t == CTRL_ATTR_MCAST_GRP_ID)
                    .and_then(|(_, d)| d.get(..4)?.try_into().ok())
                    .map(u32::from_ne_bytes);
            }
        }
        None
    }

    /// Attributes nested in an attribute's payload
    pub fn nested(d: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 4 <= d.len() {
            let al = u16::from_ne_bytes([d[i], d[i + 1]]) as usize;
            let at = u16::from_ne_bytes([d[i + 2], d[i + 3]]) & 0x3fff;
            if al < 4 || i + al > d.len() {
                break;
            }
            out.push((at, d[i + 4..i + al].to_vec()));
            i += align4(al);
        }
        out
    }

    /// A generic netlink socket joined to nl80211's `mlme` group (None: no nl80211); the caller
    /// owns the fd
    pub fn mlme_events() -> Option<i32> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_GENERIC) };
        if fd < 0 {
            return None;
        }
        let s = Sock(fd);
        let mut a = Vec::new();
        attr(CTRL_ATTR_FAMILY_NAME, b"nl80211\0", &mut a);
        let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                s.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        let fam = exchange(&s, &request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, &a))?;
        let g = mcast_group(&fam, "mlme")?;
        let r = unsafe {
            libc::setsockopt(
                s.0,
                libc::SOL_NETLINK,
                libc::NETLINK_ADD_MEMBERSHIP,
                &g as *const u32 as *const libc::c_void,
                4,
            )
        };
        if r != 0 {
            return None;
        }
        let fd = s.0;
        std::mem::forget(s);
        Some(fd)
    }

    pub fn ssid(ifname: &str) -> Option<String> {
        let cname = std::ffi::CString::new(ifname).ok()?;
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 {
            return None;
        }
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_GENERIC) };
        if fd < 0 {
            return None;
        }
        let s = Sock(fd);
        let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                s.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        let mut a = Vec::new();
        attr(CTRL_ATTR_FAMILY_NAME, b"nl80211\0", &mut a);
        let fam = exchange(&s, &request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, &a))?;
        let id = attrs(&fam)?
            .into_iter()
            .find(|(t, _)| *t == CTRL_ATTR_FAMILY_ID)
            .and_then(|(_, d)| d.get(..2).and_then(|x| x.try_into().ok()).map(u16::from_ne_bytes))?;
        let mut a = Vec::new();
        attr(NL80211_ATTR_IFINDEX, &idx.to_ne_bytes(), &mut a);
        let ans = exchange(&s, &request(id, NL80211_CMD_GET_INTERFACE, 2, &a))?;
        ssid_of(&ans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn wifi(ssid: &str) -> Seen {
        Seen { known: true, wifi: true, iface: "wlan0".into(), ssid: Some(ssid.into()), note: String::new() }
    }
    fn pol(white: bool, black: &[&str], wl: &[&str], non_wifi: bool) -> Policy {
        Policy {
            enabled: true,
            whitelist: white,
            blacklist_names: l(black),
            whitelist_names: l(wl),
            proxy_on_non_wifi: non_wifi,
        }
    }

    #[test]
    fn wifi_policy_blacklist_and_whitelist() {
        // blacklist: direct on a listed Wi-Fi only; an empty blacklist sends none direct
        assert_eq!(decide(&pol(false, &["Home"], &[], true), &wifi("Home")), Some(true));
        assert_eq!(decide(&pol(false, &["Home"], &[], true), &wifi("Cafe")), Some(false));
        assert_eq!(decide(&pol(false, &[], &[], true), &wifi("Cafe")), Some(false));
        // whitelist: direct on a Wi-Fi not listed; an empty whitelist sends every Wi-Fi direct
        assert_eq!(decide(&pol(true, &[], &["Office"], true), &wifi("Office")), Some(false));
        assert_eq!(decide(&pol(true, &[], &["Office"], true), &wifi("Home")), Some(true));
        assert_eq!(decide(&pol(true, &[], &[], true), &wifi("Home")), Some(true));
        // the other list does not count
        assert_eq!(decide(&pol(true, &["Home"], &["Home"], true), &wifi("Home")), Some(false));
        // exact match: case and spaces count
        assert_eq!(decide(&pol(false, &["Home"], &[], true), &wifi("home")), Some(false));
        assert_eq!(decide(&pol(false, &["My Cafe"], &[], true), &wifi("My  Cafe")), Some(false));
        assert_eq!(decide(&pol(false, &["My Cafe"], &[], true), &wifi("My Cafe")), Some(true));
    }

    #[test]
    fn wifi_policy_non_wifi_unknown_and_off() {
        let mobile = Seen { known: true, iface: "rmnet0".into(), ..Seen::default() };
        assert_eq!(decide(&pol(false, &["Home"], &[], true), &mobile), Some(false));
        assert_eq!(decide(&pol(false, &["Home"], &[], false), &mobile), Some(true));
        // unknown network: keep
        assert_eq!(decide(&pol(false, &["Home"], &[], false), &Seen::default()), None);
        // a station whose name cannot be read: keep
        let hidden = Seen { known: true, wifi: true, iface: "wlan0".into(), ..Seen::default() };
        assert_eq!(decide(&pol(true, &[], &[], true), &hidden), None);
        // off: the default mode, whatever the network
        let mut p = pol(false, &["Home"], &[], false);
        p.enabled = false;
        assert_eq!(decide(&p, &wifi("Home")), Some(false));
    }

    #[test]
    fn wifi_policy_settings() {
        let p = Policy::from_ini(&Ini::parse(
            "WIFI_POLICY_ENABLED=1\nWIFI_POLICY_MODE=whitelist\nWIFI_BLACKLIST=\"a 'b c'\"\nWIFI_WHITELIST=Office\nWIFI_PROXY_ON_NON_WIFI=0\n",
        ));
        assert_eq!(
            p,
            Policy {
                enabled: true,
                whitelist: true,
                blacklist_names: l(&["a", "b c"]),
                whitelist_names: l(&["Office"]),
                proxy_on_non_wifi: false
            }
        );
        // fresh install (netproxy.json wifi): off, blacklist, empty lists, proxy on non-Wi-Fi
        let d = Policy::from_ini(&Ini::parse(""));
        assert_eq!(
            d,
            Policy {
                enabled: false,
                whitelist: false,
                blacklist_names: vec![],
                whitelist_names: vec![],
                proxy_on_non_wifi: true
            }
        );
        assert!(!mask_ssid("Home Net").contains("ome"));
    }

    #[test]
    fn list_and_validation() {
        assert_eq!(ssid_list("  Home  Office Home "), l(&["Home", "Office"]));
        assert!(ssid_list("").is_empty());
        assert!(validate("K", "").is_ok());
        assert!(validate("K", "家里 Office-5G").is_ok());
        assert!(validate("K", "a\"b").is_err());
        assert!(validate("K", "a$b").is_err());
        assert!(validate("K", "a`b").is_err());
        assert!(validate("K", "a\\b").is_err());
        assert!(validate("K", "a\tb").is_err());
        assert!(validate("K", &"x".repeat(33)).is_err());
        assert!(validate("K", &"x".repeat(32)).is_ok());
    }

    #[test]
    fn names_with_spaces() {
        // findings F2-3: a name with spaces between single quotes
        assert_eq!(ssid_list("Home 'My Cafe 5G' 家里"), l(&["Home", "My Cafe 5G", "家里"]));
        assert_eq!(ssid_list("'Home'"), l(&["Home"]));
        assert_eq!(ssid_list("  'a  b'   'a  b' c"), l(&["a  b", "c"]));
        assert_eq!(ssid_list("Bob's 'Bob's iPhone'"), l(&["Bob's", "Bob's iPhone"]));
        assert_eq!(ssid_list("it's"), l(&["it's"]));
        assert_eq!(ssid_list("'x'y z'"), l(&["x'y z"]));
        assert_eq!(ssid_list("'' Home"), l(&["Home"]));
        assert!(parse_ssids("Home 'My Cafe").is_err());
        assert_eq!(ssid_list("Home 'My Cafe"), l(&["Home", "My Cafe"]));
        assert!(validate("K", "Home 'My Cafe").is_err());
        assert!(validate("K", "Home 'My Cafe 5G' 家里").is_ok());
        assert!(validate("K", "Bob's 'Bob's iPhone'").is_ok());
        assert!(validate("K", &format!("'{} {}'", "x".repeat(15), "y".repeat(16))).is_ok());
        assert!(validate("K", &format!("'{} {}'", "x".repeat(16), "y".repeat(16))).is_err());
        let v = l(&["Home", "My Cafe 5G", "家里"]);
        assert_eq!(ssid_join(&v), "Home 'My Cafe 5G' 家里");
        assert_eq!(ssid_list(&ssid_join(&v)), v);
        assert_ne!(ssid_join(&l(&["a b"])), ssid_join(&l(&["a", "b"])));
        // a Wi-Fi with spaces in its name matches
        assert_eq!(decide(&pol(false, &[], &[], true), &wifi("My Cafe 5G")), Some(false));
        let p = Policy { blacklist_names: ssid_list("'My Cafe 5G'"), ..pol(false, &[], &[], true) };
        assert_eq!(decide(&p, &wifi("My Cafe 5G")), Some(true));
    }

    #[test]
    fn default_network_rule() {
        use rtnl::*;
        let r = |priority, table, fwmark, fwmask, uid_range| Rule {
            priority,
            table,
            action: 1,
            fwmark,
            fwmask,
            oif: false,
            uid_range,
        };
        let rules = vec![
            r(0, 255, 0, 0, false),
            r(12000, 1030, 0, 0x20000, true),        // VPN
            r(21000, 1021, 0x10063, 0x1ffff, false), // explicit network
            r(22000, 1021, 0, 0xffff, false),        // default network: wlan0's table
            r(23000, 254, 0, 0xffff, false),
            r(32000, 0, 0, 0, false),
        ];
        assert_eq!(default_table(&rules), Some(1021));
        // a VPN-style rule with uid range is never the default network
        assert_eq!(default_table(&[r(100, 1030, 0, 0xffff, true)]), None);
        // plain Linux: no such rule (the main table is used)
        assert_eq!(default_table(&[r(0, 255, 0, 0, false), r(32766, 254, 0, 0, false)]), None);
    }

    #[test]
    fn rtnl_message_parse() {
        // one RTM_NEWROUTE: rtmsg (dst_len 0, table 254, unicast) + RTA_OIF 3
        let mut m = Vec::new();
        let len = 16 + 12 + 8;
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&24u16.to_ne_bytes());
        m.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&[2, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&8u16.to_ne_bytes());
        m.extend_from_slice(&4u16.to_ne_bytes());
        m.extend_from_slice(&3u32.to_ne_bytes());
        let v = rtnl::messages(&m, 12);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].0, 24);
        assert_eq!(v[0].1[4], 254);
        assert_eq!(v[0].2, vec![(4u16, 3u32.to_ne_bytes().to_vec())]);
    }

    #[test]
    fn nl80211_messages() {
        use nl80211::*;
        let mut a = Vec::new();
        attr(52, b"Home", &mut a);
        attr(5, &2u32.to_ne_bytes(), &mut a);
        let mut m = request(0x1c, 5, 2, &a);
        assert_eq!(m.len(), 20 + 8 + 8);
        assert_eq!(ssid_of(&m), Some("Home".into()));
        // an AP interface: its SSID is the hotspot's own
        let mut a = Vec::new();
        attr(52, b"Hotspot", &mut a);
        attr(5, &3u32.to_ne_bytes(), &mut a);
        assert_eq!(ssid_of(&request(0x1c, 5, 2, &a)), None);
        m[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(ssid_of(&m), None);
        let mut a = Vec::new();
        attr(52, &[0xff, 0x01], &mut a);
        assert_eq!(ssid_of(&request(0x1c, 5, 2, &a)), Some("ff01".into()));
        assert_eq!(ssid("no-such-iface0"), None);
        // CTRL_ATTR_MCAST_GROUPS: [ {NAME "config", ID 4}, {NAME "mlme", ID 7} ]
        let grp = |name: &[u8], id: u32| {
            let mut g = Vec::new();
            attr(1, name, &mut g);
            attr(2, &id.to_ne_bytes(), &mut g);
            g
        };
        let mut groups = Vec::new();
        attr(1, &grp(b"config\0", 4), &mut groups);
        attr(2, &grp(b"mlme\0", 7), &mut groups);
        let mut a = Vec::new();
        attr(7, &groups, &mut a);
        let fam = request(0x10, 1, 1, &a);
        assert_eq!(mcast_group(&fam, "mlme"), Some(7));
        assert_eq!(mcast_group(&fam, "scan"), None);
    }
}
