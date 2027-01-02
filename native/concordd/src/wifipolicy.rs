//! Wi-Fi policy (settings.ini WIFI_POLICY_ENABLED / WIFI_POLICY_MODE / WIFI_BLACKLIST /
//! WIFI_WHITELIST / WIFI_PROXY_ON_NON_WIFI): docs/ebpf-config.md §12.4, after NetProxy
//! `docs/guide/wifi-policy.md` and `ARCHITECTURE.md`「出站模式与网络策略」.
//!
//! - Only while WIFI_POLICY_ENABLED=1 concordd listens to the kernel's rtnetlink (link, address,
//!   route, rule) and nl80211 (mlme) events; no polling, no `cmd` / `dumpsys` fallback. Reading
//!   kernel state is not running `ip` / `iptables` / `tc` (§12.5).
//! - It judges the actual default uplink the way NetProxy does (`rtnl::pick_uplink`): the tables
//!   of Android's default-network rules (fwmark 0/0xffff) in priority order, or the main table
//!   elsewhere, and in them the first default route by metric whose interface is up and not a
//!   tun / tuntap / wireguard / loopback (nor kite's concord6 or `sbt…`): 464XLAT's `v4-wlan0`
//!   is skipped for the Wi-Fi's own `wlan0`. A Wi-Fi station uplink: its SSID (nl80211); blacklist hit, or whitelist miss → the
//!   actual mode becomes `direct`; else the default mode. Not a Wi-Fi (mobile data, Ethernet):
//!   WIFI_PROXY_ON_NON_WIFI=1 → default mode, 0 → direct. The hotspot is never the uplink. An
//!   unknown network (no default route, a station whose SSID cannot be read) keeps what it was;
//!   unknown at start counts as the default mode. An empty blacklist sends no Wi-Fi direct, an
//!   empty whitelist every Wi-Fi. SSIDs match exactly (case and spaces count).
//! - A change goes through mode.rs (§12.3): direct takes the eBPF DNS off for that time (a
//!   regeneration and reload only when that changes the listener), leaving restores the default
//!   mode and the saved DNS preferences. The core keeps running; no node is picked.
//! - A pass that could not finish (the state lock busy past 60 s, or the switch failed) is not
//!   dropped: it stays pending and is retried after 1 min, doubling up to 1 h (NetProxy
//!   worker.go:25-26 / :297-330 transient retry), or sooner on a network event or `wake`. A busy
//!   lock only repeats the judgment; the core is switched again only when a switch itself failed
//!   (`Pending::switch`, fix14 #6).
//! - SSIDs are masked in the log (status shows them to the panel, which needs them for the lists).
use std::sync::OnceLock;
use std::time::{Duration, Instant};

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

/// Read everything queued on an event socket. false: the socket broke (an error other than
/// "nothing more" / a dropped-events overflow / an interrupt), so it is resubscribed (bughunt2 #3).
fn drain(fd: i32) -> bool {
    let mut b = [0u8; 16384];
    loop {
        let n = unsafe { libc::recv(fd, b.as_mut_ptr() as *mut libc::c_void, b.len(), libc::MSG_DONTWAIT) };
        if n > 0 {
            continue;
        }
        if n == 0 {
            return true;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => continue,
            // ENOBUFS: the kernel dropped events; the pass that follows looks at the network anyway
            Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK || e == libc::ENOBUFS => return true,
            _ => return false,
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

// ------------------------------------------------------------------ retry (API-4)

/// NetProxy dfa0788 worker/worker.go:25-26 `workerTransientRetryBase` / `workerTransientRetryMax`
pub const RETRY_BASE: Duration = Duration::from_secs(60);
pub const RETRY_MAX: Duration = Duration::from_secs(3600);

/// The wait before retry `attempt` (1 = the first retry): NetProxy worker.go:330-350
/// `workerRetryDelay` for a transient failure (the base, doubled per attempt, capped at the max).
pub fn retry_delay(attempt: u32) -> Duration {
    let mut d = RETRY_BASE;
    for _ in 1..attempt.max(1) {
        if d >= RETRY_MAX {
            break;
        }
        if d > RETRY_MAX / 2 {
            d = RETRY_MAX;
            break;
        }
        d *= 2;
    }
    d.min(RETRY_MAX)
}

// ------------------------------------------------------------------ event subscriptions (bughunt2 #3)

/// The first wait before subscribing again: NetProxy dfa0788 worker/network.go:195
/// (`runNetworkEventSource`, `retry := time.Second`)
pub const SUB_RETRY_FIRST: Duration = Duration::from_secs(1);
/// The longest wait, and how long a subscription must have lived for the wait to start over at
/// [`SUB_RETRY_FIRST`]: NetProxy worker/network.go:16 `networkEventRetryInterval`, :207-216
pub const SUB_RETRY_MAX: Duration = Duration::from_secs(30);

/// When an event socket is next subscribed: NetProxy worker/network.go:194-219
/// `runNetworkEventSource` (1 s, doubled per failure, capped at 30 s; back to 1 s once a
/// subscription had lived 30 s).
#[derive(Clone, Debug, PartialEq)]
pub struct Resub {
    delay: Duration,
    /// Some: subscribed since then
    up_since: Option<Instant>,
    /// down: the next attempt is due then
    due: Instant,
}

impl Resub {
    /// Not subscribed yet; the first attempt is due now
    pub fn new(now: Instant) -> Resub {
        Resub { delay: SUB_RETRY_FIRST, up_since: None, due: now }
    }
    /// An attempt succeeded
    pub fn up(&mut self, now: Instant) {
        self.up_since = Some(now);
    }
    /// An attempt failed, or a live subscription broke: the next attempt waits
    pub fn failed(&mut self, now: Instant) {
        if let Some(t) = self.up_since.take() {
            if now.saturating_duration_since(t) >= SUB_RETRY_MAX {
                self.delay = SUB_RETRY_FIRST;
            }
        }
        self.due = now + self.delay;
        self.delay = (self.delay * 2).min(SUB_RETRY_MAX);
    }
    pub fn is_up(&self) -> bool {
        self.up_since.is_some()
    }
    /// Down and the next attempt is due
    pub fn is_due(&self, now: Instant) -> bool {
        self.up_since.is_none() && now >= self.due
    }
    /// ms until the next attempt (None: subscribed, nothing to retry)
    pub fn due_ms(&self, now: Instant) -> Option<i32> {
        if self.up_since.is_some() {
            return None;
        }
        Some(ms_until(now, self.due))
    }
}

fn ms_until(now: Instant, at: Instant) -> i32 {
    let d = at.saturating_duration_since(now);
    // round up so the poll does not wake a hair early and spin
    i32::try_from((d.as_micros() + 999) / 1000).unwrap_or(i32::MAX)
}

/// The sooner of poll timeouts (-1: no timeout)
pub fn sooner(a: i32, b: Option<i32>) -> i32 {
    match b {
        None => a,
        Some(b) if a < 0 => b,
        Some(b) => a.min(b),
    }
}

/// How long the events must stay quiet before the policy judges (a connect is link + address +
/// route + rule, a burst of events in a few hundred milliseconds)
pub const SETTLE_MS: i32 = 800;
/// B4: the longest a burst is let settle, from its first event. Events that never stay quiet for
/// SETTLE_MS (RAs or addresses changing all the time, a flapping VPN or hotspot, nl80211 MLME
/// events while scanning) would otherwise put off the judgement, and a pending retry, for as long
/// as they last; at this limit the policy judges once anyway.
pub const SETTLE_MAX: Duration = Duration::from_secs(4);

/// How long to wait for the next event of a burst that began at `first`, at `now`: SETTLE_MS, or
/// what is left of SETTLE_MAX when that is less; None once SETTLE_MAX has passed (judge now).
pub fn settle_wait_ms(first: Instant, now: Instant) -> Option<i32> {
    let left = SETTLE_MAX.checked_sub(now.saturating_duration_since(first)).filter(|d| !d.is_zero())?;
    Some(ms_until(now, now + left).min(SETTLE_MS))
}

/// Let a burst of events that began at `first` settle. Each round `round(now, wait)` reads the
/// events that came (now: the clock's reading for it) and, with Some(ms), waits up to ms for
/// another, answering whether one came; with None (SETTLE_MAX has passed) it waits for nothing
/// and the burst ends. It ends as well once a wait passes with no event.
pub fn settle(first: Instant, now: &mut dyn FnMut() -> Instant, round: &mut dyn FnMut(Instant, Option<i32>) -> bool) {
    loop {
        let t = now();
        let ms = settle_wait_ms(first, t);
        if !round(t, ms) || ms.is_none() {
            break;
        }
    }
}

/// One event socket the thread keeps open while the policy is on (rtnetlink or nl80211's mlme)
pub struct Sub {
    name: &'static str,
    open: fn() -> Option<i32>,
    fd: Option<i32>,
    back: Resub,
    /// the current failure streak was logged
    warned: bool,
}

impl Sub {
    pub fn new(name: &'static str, open: fn() -> Option<i32>, now: Instant) -> Sub {
        Sub { name, open, fd: None, back: Resub::new(now), warned: false }
    }
    /// the fd to poll (-1: none)
    pub fn fd(&self) -> i32 {
        self.fd.unwrap_or(-1)
    }
    /// Subscribe when down and due. true: a subscription was made now (the caller looks at the
    /// network once more, as NetProxy's source notifies right after subscribing:
    /// worker/network_events_unix.go:100).
    pub fn ensure(&mut self, now: Instant, log: &mut dyn FnMut(&str)) -> bool {
        if self.fd.is_some() || !self.back.is_due(now) {
            return false;
        }
        match (self.open)() {
            Some(fd) => {
                self.fd = Some(fd);
                self.back.up(now);
                if self.warned {
                    log(&format!("订阅 {} 已恢复", self.name));
                }
                self.warned = false;
                true
            }
            None => {
                self.back.failed(now);
                if !self.warned {
                    log(&format!("订阅 {} 失败，按退避重试（1 秒起，最长 30 秒）", self.name));
                }
                self.warned = true;
                false
            }
        }
    }
    /// The socket broke: close it, subscribe again after the backoff
    pub fn broke(&mut self, now: Instant, log: &mut dyn FnMut(&str)) {
        self.close_fd();
        self.back.failed(now);
        if !self.warned {
            log(&format!("{} 事件订阅中断，按退避重新订阅", self.name));
        }
        self.warned = true;
    }
    /// The policy went off: close and start over next time it is on
    pub fn reset(&mut self, now: Instant) {
        self.close_fd();
        self.back = Resub::new(now);
        self.warned = false;
    }
    pub fn due_ms(&self, now: Instant) -> Option<i32> {
        self.back.due_ms(now)
    }
    fn close_fd(&mut self) {
        if let Some(fd) = self.fd.take() {
            unsafe { libc::close(fd) };
        }
    }
}

impl Drop for Sub {
    fn drop(&mut self) {
        self.close_fd();
    }
}

/// One round's opening while the policy is on: subscribe first, then judge (bughunt2 #3;
/// NetProxy worker/network.go:103-107 starts the event source before the first evaluation at
/// :154), so a change between the look and the subscription is not lost.
pub fn open_then_pass(subs: &mut [Sub], now: Instant, log: &mut dyn FnMut(&str), pass: &mut dyn FnMut()) {
    for s in subs.iter_mut() {
        s.ensure(now, log);
    }
    pass();
}

/// How a pass ended (fix14 #6: a busy lock is not a failed switch)
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    /// judged, and the core is where the decision wants it
    Settled,
    /// the state lock stayed busy: nothing was judged; only the judgment is repeated
    LockBusy,
    /// judged, but bringing the core to the decision failed: the switch is repeated
    SwitchFailed,
}

/// What the thread keeps between passes: whether the first pass is still to settle, how many
/// passes in a row left their decision pending, and whether a switch itself is owed (a failed
/// `mode::switch`; a busy lock never sets it).
#[derive(Clone, Debug, PartialEq)]
pub struct Pending {
    pub first: bool,
    pub attempt: u32,
    pub switch: bool,
}

impl Default for Pending {
    fn default() -> Pending {
        Pending { first: true, attempt: 0, switch: false }
    }
}

impl Pending {
    /// A pass ended: anything but Settled keeps the decision pending (and the first pass's
    /// default for an unknown network); SwitchFailed also owes the switch, LockBusy keeps what
    /// was owed before.
    pub fn done(&mut self, o: Outcome) {
        match o {
            Outcome::Settled => {
                self.first = false;
                self.attempt = 0;
                self.switch = false;
            }
            Outcome::LockBusy => self.attempt = self.attempt.saturating_add(1),
            Outcome::SwitchFailed => {
                self.attempt = self.attempt.saturating_add(1);
                self.switch = true;
            }
        }
    }

    /// The poll timeout until the retry is due (ms; -1: nothing pending, wait for an event)
    pub fn poll_ms(&self) -> i32 {
        if self.attempt == 0 {
            -1
        } else {
            i32::try_from(retry_delay(self.attempt).as_millis()).unwrap_or(i32::MAX)
        }
    }
}

/// Apply what the policy decided now (takes the state lock). `first`: the first look since the
/// daemon started (an unknown network then means the default mode). `retry_switch`: an earlier
/// switch failed, so the core is brought to the actual mode even when the decision itself did not
/// change (`mode::switch` only acts on a difference). A pass that only found the lock busy owes
/// no switch (fix14 #6): its retry judges again and switches only on a change.
pub fn evaluate(p: &Paths, first: bool, retry_switch: bool) -> Outcome {
    evaluate_within(p, first, retry_switch, Duration::from_secs(60))
}

/// [`evaluate`] waiting at most `lock_wait` for the state lock
fn evaluate_within(p: &Paths, first: bool, retry_switch: bool, lock_wait: Duration) -> Outcome {
    let ini = Ini::load(&p.settings_ini());
    let pol = Policy::from_ini(&ini);
    let seen = if pol.enabled { observe() } else { Seen::default() };
    let want = decide(&pol, &seen).or(first.then_some(false));
    let Some(_g) = crate::util::STATE_LOCK.take(p, lock_wait) else {
        crate::util::log(p, "wifi-policy", "状态锁一直被占用，本次没有判定，稍后重试");
        return Outcome::LockBusy;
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
    if st != before {
        st.save(&p.run);
    }
    if !changed && !retry_switch {
        return Outcome::Settled;
    }
    if !changed {
        crate::util::log(p, "wifi-policy", "重试上次未完成的模式切换");
        return switch_now(p, &ini);
    }
    let why = match (&seen.ssid, seen.wifi, st.policy_direct) {
        (Some(s), true, true) => format!("Wi-Fi「{}」命中策略，切到 direct", mask_ssid(s)),
        (Some(s), true, false) => format!("Wi-Fi「{}」不在策略范围，恢复默认模式", mask_ssid(s)),
        (_, false, true) if pol.enabled => "非 Wi-Fi 上联且不代理非 Wi-Fi，切到 direct".to_string(),
        _ => "恢复默认模式".to_string(),
    };
    crate::util::log(p, "wifi-policy", &why);
    switch_now(p, &ini)
}

/// `mode::switch` with the plain apply (caller holds the state lock); a failure is noted in the
/// state and leaves the pass unsettled with the switch owed.
fn switch_now(p: &Paths, ini: &Ini) -> Outcome {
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
    match mode::switch(p, ini, &apply) {
        Ok(_) => Outcome::Settled,
        Err(e) => {
            let mut st = State::load(&p.run);
            st.note = format!("切换核心模式失败：{e}（稍后重试）");
            st.save(&p.run);
            Outcome::SwitchFailed
        }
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
        let mut pend = Pending::default();
        // when the pending decision's retry is due (None: nothing pending)
        let mut retry_at: Option<Instant> = None;
        let pass = |pend: &mut Pending, retry_at: &mut Option<Instant>| {
            let o = evaluate(&p, pend.first, pend.switch);
            pend.done(o);
            *retry_at = None;
            if o != Outcome::Settled {
                let d = retry_delay(pend.attempt);
                *retry_at = Some(Instant::now() + d);
                crate::util::log(
                    &p,
                    "wifi-policy",
                    &format!("本次判定未完成，{} 秒后重试（第 {} 次）", d.as_secs(), pend.attempt),
                );
            }
        };
        let lp = p.clone();
        let mut log = move |m: &str| crate::util::log(&lp, "wifi-policy", m);
        // the event sockets outlive a wake while the policy stays on (bughunt2 #3): they are not
        // torn down and rebuilt around every pass
        let now = Instant::now();
        let mut subs = [Sub::new("rtnetlink", rtnl::events, now), Sub::new("nl80211", nl80211::mlme_events, now)];
        loop {
            let ini = Ini::load(&p.settings_ini());
            if !mode::policy_on(&ini) {
                for s in subs.iter_mut() {
                    s.reset(Instant::now());
                }
                pass(&mut pend, &mut retry_at);
                // off: nothing to listen to until the settings change (or a pending retry is due)
                if pend.attempt == 0 {
                    while !wait(&[efd], -1)[0] {}
                    read_wake(efd);
                } else if wait(&[efd], pend.poll_ms())[0] {
                    read_wake(efd);
                }
                continue;
            }
            open_then_pass(&mut subs, Instant::now(), &mut log, &mut || pass(&mut pend, &mut retry_at));
            loop {
                let now = Instant::now();
                let mut ms = retry_at.map_or(-1, |t| ms_until(now, t));
                for s in &subs {
                    ms = sooner(ms, s.due_ms(now));
                }
                let fds = [efd, subs[0].fd(), subs[1].fd()];
                let r = wait(&fds, ms);
                if r[0] {
                    read_wake(efd);
                    break;
                }
                let mut look = false;
                if r[1] || r[2] {
                    // let a burst of events settle (a connect is link + address + route + rule),
                    // for SETTLE_MAX at most from its first event (B4)
                    settle(Instant::now(), &mut Instant::now, &mut |now, ms| {
                        for s in subs.iter_mut() {
                            if s.fd() >= 0 && !drain(s.fd()) {
                                s.broke(now, &mut log);
                            }
                        }
                        let ev = [subs[0].fd(), subs[1].fd()];
                        match ms {
                            Some(ms) if ev.iter().any(|&fd| fd >= 0) => wait(&ev, ms).iter().any(|x| *x),
                            _ => false,
                        }
                    });
                    look = true;
                }
                // a socket down and due: subscribe again; a new subscription looks once more,
                // since what changed while it was down was not heard
                let now = Instant::now();
                for s in subs.iter_mut() {
                    if s.ensure(now, &mut log) {
                        look = true;
                    }
                }
                // the pending decision's retry is due
                if matches!(retry_at, Some(t) if Instant::now() >= t) {
                    look = true;
                }
                if look {
                    pass(&mut pend, &mut retry_at);
                }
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
    const RTM_NEWLINK: u16 = 16;
    const RTM_GETLINK: u16 = 18;
    const RTA_OIF: u16 = 4;
    const RTA_PRIORITY: u16 = 6;
    const RTA_TABLE: u16 = 15;
    const RTN_UNICAST: u8 = 1;
    const IFLA_IFNAME: u16 = 3;
    const IFLA_LINKINFO: u16 = 18;
    const IFLA_INFO_KIND: u16 = 1;
    const IFF_UP: u32 = 0x1;
    const IFF_LOOPBACK: u32 = 0x8;
    /// the main table: plain Linux has no Android default-network rule
    const RT_TABLE_MAIN: u32 = 254;
    /// the fake IPv6 dummy the core's listener adds (core-ebpf tc `fake6_runtime::FAKE6_IFNAME`)
    const FAKE6_IFNAME: &str = "concord6";
    /// the host end of a socket_assign delivery pair: `sbt` + 8 lowercase hex (core-ebpf probe
    /// `default_iface::is_tc_delivery_interface`, sing-ebpf `runtime.IsTCDeliveryInterface`;
    /// concordd does not link that crate)
    const TC_DELIVERY_PREFIX: &str = "sbt";
    const TC_DELIVERY_SUFFIX_LEN: usize = 8;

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

    /// Android's default-network rules (netd RULE_PRIORITY_DEFAULT_NETWORK, `from all fwmark
    /// 0x0/0xffff iif lo lookup wlan0`): every `fwmark 0x0/0xffff` rule that looks up a table,
    /// no uid range (VPN), no oif, in priority order (equal priorities keep the dump's order),
    /// each table once. NetProxy dfa0788 worker/network_route_unix.go:36-54 (rules of both
    /// families sorted by priority, `Mask == 0xFFFF && Mark == 0 && Table > 0`, tried one by
    /// one). Empty elsewhere (then the main table).
    pub fn default_tables(rules: &[Rule]) -> Vec<u32> {
        let mut v: Vec<&Rule> = rules
            .iter()
            .filter(|r| {
                r.action == FR_ACT_TO_TBL
                    && r.fwmark == 0
                    && r.fwmask == 0xffff
                    && !r.oif
                    && !r.uid_range
                    && !matches!(r.table, 0 | 253 | 254 | 255)
            })
            .collect();
        v.sort_by_key(|r| r.priority);
        let mut out: Vec<u32> = Vec::new();
        for r in v {
            if !out.contains(&r.table) {
                out.push(r.table);
            }
        }
        out
    }

    /// The first of `default_tables` (the lowest-priority default-network rule's table)
    pub fn default_table(rules: &[Rule]) -> Option<u32> {
        default_tables(rules).first().copied()
    }

    /// One route as the uplink choice needs it
    #[derive(Clone, Debug, PartialEq)]
    pub struct Route {
        pub table: u32,
        pub dst_len: u8,
        pub kind: u8,
        /// RTA_OIF (0: none, e.g. a multipath route)
        pub oif: u32,
        /// RTA_PRIORITY (the metric; 0 when absent)
        pub priority: u32,
    }

    /// One link as the uplink choice needs it
    #[derive(Clone, Debug, PartialEq)]
    pub struct Link {
        pub index: u32,
        pub name: String,
        pub up: bool,
        pub loopback: bool,
        /// IFLA_INFO_KIND (`tun`, `wireguard`, `dummy`, ...; empty for a plain device)
        pub kind: String,
    }

    /// The host end of a socket_assign delivery pair (see TC_DELIVERY_PREFIX)
    pub fn is_tc_delivery_interface(name: &str) -> bool {
        name.strip_prefix(TC_DELIVERY_PREFIX)
            .is_some_and(|s| s.len() == TC_DELIVERY_SUFFIX_LEN && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')))
    }

    /// A link that can be the uplink: NetProxy network_route_unix.go:81-84 (a name, up, not
    /// `tun` / `tuntap` / `wireguard`, not loopback: 464XLAT's `v4-wlan0` is a tun), and in kite
    /// also not the core's own concord6 dummy or an `sbt…` delivery pair.
    pub fn usable(l: &Link) -> bool {
        !l.name.is_empty()
            && l.up
            && !l.loopback
            && !matches!(l.kind.as_str(), "tun" | "tuntap" | "wireguard")
            && l.name != FAKE6_IFNAME
            && !is_tc_delivery_interface(&l.name)
    }

    /// The default uplink's name: NetProxy network_route_unix.go:36-88
    /// `ReadActiveNetworkInterface`. Each default-network table in rule order (the main table
    /// when there is none); in it the default routes (dst_len 0) of both families sorted by
    /// priority (stable: IPv4 before IPv6 at equal metric, as a FAMILY_ALL dump gives them); the
    /// first whose outgoing link is `usable`. Only unicast routes count (a blackhole /
    /// unreachable default is no uplink).
    pub fn pick_uplink(rules: &[Rule], routes: &[Route], links: &[Link]) -> Option<String> {
        let mut tables = default_tables(rules);
        if tables.is_empty() {
            tables.push(RT_TABLE_MAIN);
        }
        for table in tables {
            let mut rs: Vec<&Route> =
                routes.iter().filter(|r| r.table == table && r.dst_len == 0 && r.kind == RTN_UNICAST).collect();
            rs.sort_by_key(|r| r.priority);
            for r in rs {
                if r.oif == 0 {
                    continue;
                }
                if let Some(l) = links.iter().find(|l| l.index == r.oif) {
                    if usable(l) {
                        return Some(l.name.clone());
                    }
                }
            }
        }
        None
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
        // the request's body is the family header itself (rtmsg / fib_rule_hdr 12, ifinfomsg 16)
        let len = 16 + hdr;
        let mut m = Vec::with_capacity(len);
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        m.extend_from_slice(&1u32.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        let mut body = vec![0u8; hdr];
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

    /// The default routes (dst_len 0) of every table in one family
    fn default_routes(family: u8) -> Option<Vec<Route>> {
        Some(
            dump(RTM_GETROUTE, family, 12)?
                .into_iter()
                .filter(|(t, h, _)| *t == RTM_NEWROUTE && h.len() == 12 && h[1] == 0)
                .map(|(_, h, a)| route_of(&h, &a))
                .collect(),
        )
    }

    /// A route from its rtmsg and attributes
    pub fn route_of(h: &[u8], a: &[(u16, Vec<u8>)]) -> Route {
        Route {
            table: u32_of(a, RTA_TABLE).unwrap_or(u32::from(h[4])),
            dst_len: h[1],
            kind: h[7],
            oif: u32_of(a, RTA_OIF).unwrap_or(0),
            priority: u32_of(a, RTA_PRIORITY).unwrap_or(0),
        }
    }

    /// A link from its ifinfomsg and attributes (None: too short)
    pub fn link_of(h: &[u8], a: &[(u16, Vec<u8>)]) -> Option<Link> {
        let index = i32::from_ne_bytes(h.get(4..8)?.try_into().ok()?);
        let flags = u32::from_ne_bytes(h.get(8..12)?.try_into().ok()?);
        let cstr = |d: &[u8]| String::from_utf8_lossy(d.split(|b| *b == 0).next().unwrap_or(&[])).into_owned();
        let name = a.iter().find(|(t, _)| *t == IFLA_IFNAME).map(|(_, d)| cstr(d)).unwrap_or_default();
        let kind = a
            .iter()
            .find(|(t, _)| *t == IFLA_LINKINFO)
            .and_then(|(_, d)| super::nl80211::nested(d).into_iter().find(|(t, _)| *t == IFLA_INFO_KIND))
            .map(|(_, d)| cstr(&d))
            .unwrap_or_default();
        Some(Link {
            index: u32::try_from(index).unwrap_or(0),
            name,
            up: flags & IFF_UP != 0,
            loopback: flags & IFF_LOOPBACK != 0,
            kind,
        })
    }

    fn links() -> Option<Vec<Link>> {
        Some(
            dump(RTM_GETLINK, libc::AF_UNSPEC as u8, 16)?
                .into_iter()
                .filter(|(t, h, _)| *t == RTM_NEWLINK && h.len() == 16)
                .filter_map(|(_, h, a)| link_of(&h, &a))
                .collect(),
        )
    }

    /// The interface of the default uplink (`pick_uplink`), None when there is none (offline, or
    /// unreadable)
    pub fn default_uplink() -> Option<String> {
        let mut rs = rules(libc::AF_INET as u8);
        rs.extend(rules(libc::AF_INET6 as u8));
        let (v4, v6) = (default_routes(libc::AF_INET as u8), default_routes(libc::AF_INET6 as u8));
        if v4.is_none() && v6.is_none() {
            return None;
        }
        let routes: Vec<Route> = v4.into_iter().chain(v6).flatten().collect();
        pick_uplink(&rs, &routes, &links()?)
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

    #[test]
    fn settle_waits_for_quiet_but_never_past_its_limit() {
        // B4: SETTLE_MS for the next event, what is left of SETTLE_MAX near its end, none after it
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        assert_eq!(settle_wait_ms(t0, t0), Some(SETTLE_MS));
        assert_eq!(settle_wait_ms(t0, t0 + ms(3000)), Some(SETTLE_MS));
        assert_eq!(settle_wait_ms(t0, t0 + ms(3500)), Some(500));
        assert_eq!(settle_wait_ms(t0, t0 + ms(3999)), Some(1));
        assert_eq!(settle_wait_ms(t0, t0 + SETTLE_MAX), None);
        assert_eq!(settle_wait_ms(t0, t0 + ms(60_000)), None);
    }

    /// `settle` on a clock the test moves: an event comes every `every` ms for `for_ms` ms from
    /// the first; returns (when the burst ended, rounds, the longest wait asked for)
    fn settle_on(every: u64, for_ms: u64) -> (Duration, u32, i32) {
        use std::cell::Cell;
        let t0 = Instant::now();
        let clock = Cell::new(t0);
        let (mut rounds, mut longest) = (0u32, 0i32);
        settle(t0, &mut || clock.get(), &mut |now, wait| {
            assert_eq!(now, clock.get());
            rounds += 1;
            let Some(w) = wait else { return false };
            longest = longest.max(w);
            let gone = now.duration_since(t0).as_millis() as u64;
            // the next event: at the next multiple of `every`, while the events last
            let next = (gone / every + 1) * every;
            if next < for_ms && next - gone <= w as u64 {
                clock.set(t0 + Duration::from_millis(next));
                true
            } else {
                clock.set(now + Duration::from_millis(w as u64));
                false
            }
        });
        (clock.get().duration_since(t0), rounds, longest)
    }

    #[test]
    fn settle_ends_a_burst_that_goes_quiet() {
        // three events 100 ms apart, then quiet: judged SETTLE_MS after the last one
        let (end, rounds, longest) = settle_on(100, 300);
        assert_eq!(end, Duration::from_millis(200 + SETTLE_MS as u64));
        assert_eq!(rounds, 3);
        assert_eq!(longest, SETTLE_MS);
    }

    #[test]
    fn settle_judges_at_its_limit_while_events_never_stop() {
        // an event every 250 ms for an hour (never quiet for SETTLE_MS): judged at SETTLE_MAX
        let (end, rounds, _) = settle_on(250, 3_600_000);
        assert_eq!(end, SETTLE_MAX);
        // 0, 250, …, 3750 ms, then the round at 4000 ms that reads the last events and ends
        assert_eq!(rounds, 17);
        // every 300 ms: the wait at 3900 ms is cut to the 100 ms left, no event in it, judged
        let (end, rounds, _) = settle_on(300, 3_600_000);
        assert_eq!(end, SETTLE_MAX);
        assert_eq!(rounds, 14);
        // events faster than a millisecond apart: the same limit
        let (end, _, _) = settle_on(1, 3_600_000);
        assert_eq!(end, SETTLE_MAX);
    }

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

    fn link(index: u32, name: &str, up: bool, kind: &str) -> rtnl::Link {
        rtnl::Link { index, name: name.into(), up, loopback: false, kind: kind.into() }
    }
    fn route(table: u32, oif: u32, priority: u32) -> rtnl::Route {
        rtnl::Route { table, dst_len: 0, kind: 1, oif, priority }
    }
    fn dnet(priority: u32, table: u32) -> rtnl::Rule {
        rtnl::Rule { priority, table, action: 1, fwmark: 0, fwmask: 0xffff, oif: false, uid_range: false }
    }

    #[test]
    fn uplink_464xlat_wifi_is_wlan0() {
        // DP-3: IPv6-only Wi-Fi with 464XLAT. wlan0's table has clatd's IPv4 default over the tun
        // `v4-wlan0` (metric 0, dumped first) and the IPv6 default over wlan0 (metric 1024):
        // NetProxy network_route_unix.go:82 skips the tun, so the uplink is wlan0.
        let rules = vec![dnet(22000, 1021)];
        let routes = vec![route(1021, 30, 0), route(1021, 20, 1024)];
        let links = vec![link(1, "lo", true, ""), link(20, "wlan0", true, ""), link(30, "v4-wlan0", true, "tun")];
        assert_eq!(rtnl::pick_uplink(&rules, &routes, &links), Some("wlan0".into()));
        // a plain IPv4 Wi-Fi still gives wlan0 through its IPv4 default
        assert_eq!(rtnl::pick_uplink(&rules, &[route(1021, 20, 0)], &links), Some("wlan0".into()));
    }

    #[test]
    fn uplink_skips_unusable_links_and_sorts_routes() {
        use rtnl::*;
        let rules = vec![dnet(22000, 1021)];
        let mut lo = link(1, "lo", true, "");
        lo.loopback = true;
        let links = vec![
            lo,
            link(2, "rmnet_data0", true, ""),
            link(3, "wlan0", false, ""),
            link(4, "concord6", true, "dummy"),
            link(5, "sbt0123abcd", true, "veth"),
            link(6, "wg0", true, "wireguard"),
            link(7, "tun9", true, "tuntap"),
            link(8, "eth0", true, ""),
        ];
        // every route over an unusable link is skipped; the usable one wins whatever its metric
        let routes = vec![
            route(1021, 1, 0),
            route(1021, 3, 1),
            route(1021, 4, 2),
            route(1021, 5, 3),
            route(1021, 6, 4),
            route(1021, 7, 5),
            route(1021, 0, 6),  // multipath: no oif
            route(1021, 99, 7), // gone
            route(1021, 2, 900),
        ];
        assert_eq!(pick_uplink(&rules, &routes, &links), Some("rmnet_data0".into()));
        // routes by metric, not by dump order
        assert_eq!(pick_uplink(&rules, &[route(1021, 2, 100), route(1021, 8, 10)], &links), Some("eth0".into()));
        // a blackhole / unreachable default and a non-default route are no uplink
        let mut bh = route(1021, 8, 0);
        bh.kind = 6;
        let mut net = route(1021, 8, 0);
        net.dst_len = 24;
        assert_eq!(pick_uplink(&rules, &[bh, net], &links), None);
        // a route in another table does not count
        assert_eq!(pick_uplink(&rules, &[route(1030, 8, 0)], &links), None);
        assert!(is_tc_delivery_interface("sbt0123abcd"));
        assert!(!is_tc_delivery_interface("sbt0123abc"));
        assert!(!is_tc_delivery_interface("sbt0123ABCD"));
        assert!(!usable(&link(4, "concord6", true, "")));
    }

    #[test]
    fn uplink_tables_in_rule_order() {
        use rtnl::*;
        let links = vec![link(2, "rmnet_data0", true, ""), link(3, "wlan0", true, ""), link(8, "eth0", true, "")];
        // rules out of order: the lower priority's table first; a table with no usable default
        // falls through to the next rule's (NetProxy tries the rules one by one)
        let rules = vec![dnet(23000, 1030), dnet(22000, 1021), dnet(22500, 1021)];
        assert_eq!(default_tables(&rules), vec![1021, 1030]);
        assert_eq!(default_table(&rules), Some(1021));
        assert_eq!(pick_uplink(&rules, &[route(1030, 2, 0), route(1021, 3, 0)], &links), Some("wlan0".into()));
        let down = vec![link(2, "rmnet_data0", true, ""), link(3, "wlan0", false, "")];
        assert_eq!(pick_uplink(&rules, &[route(1030, 2, 0), route(1021, 3, 0)], &down), Some("rmnet_data0".into()));
        // plain Linux (no default-network rule): the main table
        let main = vec![Rule { fwmask: 0, ..dnet(32766, 254) }];
        assert_eq!(pick_uplink(&main, &[route(254, 8, 100), route(1021, 3, 0)], &links), Some("eth0".into()));
        assert_eq!(pick_uplink(&[], &[route(254, 8, 100)], &links), Some("eth0".into()));
    }

    #[test]
    fn rtnl_link_and_route_parse() {
        // RTM_NEWLINK: ifinfomsg (index 30, IFF_UP) + IFLA_IFNAME "v4-wlan0" + IFLA_LINKINFO {KIND "tun"}
        let mut a = Vec::new();
        nl80211::attr(3, b"v4-wlan0\0", &mut a);
        let mut info = Vec::new();
        nl80211::attr(1, b"tun\0", &mut info);
        nl80211::attr(18 | 0x8000, &info, &mut a);
        let len = 16 + 16 + a.len();
        let mut m = Vec::new();
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&16u16.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&30i32.to_ne_bytes());
        m.extend_from_slice(&(0x1u32 | 0x40).to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&a);
        let v = rtnl::messages(&m, 16);
        assert_eq!(v.len(), 1);
        let l = rtnl::link_of(&v[0].1, &v[0].2).unwrap();
        assert_eq!(l, link(30, "v4-wlan0", true, "tun"));
        assert!(!rtnl::usable(&l));
        assert_eq!(rtnl::link_of(&[0; 8], &[]), None);
        // RTM_NEWROUTE: rtmsg (AF_INET6, dst_len 0, table 1021 in RTA_TABLE, unicast) + OIF 20 + PRIORITY 1024
        let h = [10u8, 0, 0, 0, 252, 3, 0, 1, 0, 0, 0, 0];
        let a = vec![
            (15u16, 1021u32.to_ne_bytes().to_vec()),
            (4, 20u32.to_ne_bytes().to_vec()),
            (6, 1024u32.to_ne_bytes().to_vec()),
        ];
        assert_eq!(rtnl::route_of(&h, &a), route(1021, 20, 1024));
    }

    #[test]
    fn subscription_backoff_like_netproxy() {
        // bughunt2 #3: NetProxy worker/network.go:194-219 — 1 s doubling to 30 s; back to 1 s
        // once a subscription had lived 30 s
        let t0 = Instant::now();
        let mut r = Resub::new(t0);
        assert!(r.is_due(t0));
        assert_eq!(r.due_ms(t0), Some(0));
        let mut waits = Vec::new();
        for _ in 0..7 {
            r.failed(t0);
            waits.push(r.due_ms(t0).unwrap());
        }
        assert_eq!(waits, [1000, 2000, 4000, 8000, 16000, 30000, 30000]);
        assert!(!r.is_due(t0));
        assert!(r.is_due(t0 + Duration::from_secs(30)));
        // up only briefly: the backoff keeps growing from where it was
        r.up(t0);
        assert!(r.is_up() && !r.is_due(t0 + Duration::from_secs(99)));
        assert_eq!(r.due_ms(t0), None);
        r.failed(t0 + Duration::from_secs(5));
        assert_eq!(r.due_ms(t0 + Duration::from_secs(5)), Some(30000));
        // up for 30 s: starts over at 1 s
        let t1 = t0 + Duration::from_secs(100);
        r.up(t1);
        r.failed(t1 + SUB_RETRY_MAX);
        assert_eq!(r.due_ms(t1 + SUB_RETRY_MAX), Some(1000));
        // the poll takes the sooner timeout; -1 is none
        assert_eq!(sooner(-1, None), -1);
        assert_eq!(sooner(-1, Some(1000)), 1000);
        assert_eq!(sooner(60_000, Some(1000)), 1000);
        assert_eq!(sooner(500, Some(1000)), 500);
        assert_eq!(sooner(500, None), 500);
    }

    #[test]
    fn subscribe_before_judging_and_retry_a_failed_subscription() {
        // bughunt2 #3: the socket is opened before the pass (NetProxy network.go:103-107 then
        // :154); a failed subscription is retried after the backoff, logged once per streak, and a
        // new subscription asks for one more look
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;
        static ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
        static FAILS_LEFT: AtomicUsize = AtomicUsize::new(2);
        fn open_ok() -> Option<i32> {
            ORDER.lock().unwrap().push("open");
            let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
            (fd >= 0).then_some(fd)
        }
        fn open_flaky() -> Option<i32> {
            if FAILS_LEFT.load(Ordering::SeqCst) > 0 {
                FAILS_LEFT.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
            let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
            (fd >= 0).then_some(fd)
        }
        let t0 = Instant::now();
        let mut logs: Vec<String> = Vec::new();
        let mut log = |m: &str| logs.push(m.to_string());

        let mut subs = [Sub::new("rtnetlink", open_ok, t0)];
        open_then_pass(&mut subs, t0, &mut log, &mut || ORDER.lock().unwrap().push("pass"));
        assert_eq!(*ORDER.lock().unwrap(), ["open", "pass"]);
        assert!(subs[0].fd() >= 0);
        // already up: a later round does not reopen it
        open_then_pass(&mut subs, t0, &mut log, &mut || ORDER.lock().unwrap().push("pass"));
        assert_eq!(*ORDER.lock().unwrap(), ["open", "pass", "pass"]);

        let mut s = Sub::new("nl80211", open_flaky, t0);
        assert!(!s.ensure(t0, &mut log));
        assert_eq!((s.fd(), s.due_ms(t0)), (-1, Some(1000)));
        // not due yet: no attempt
        assert!(!s.ensure(t0 + Duration::from_millis(500), &mut log));
        assert_eq!(FAILS_LEFT.load(Ordering::SeqCst), 1);
        let t1 = t0 + Duration::from_secs(1);
        assert!(!s.ensure(t1, &mut log));
        assert_eq!(s.due_ms(t1), Some(2000));
        let t2 = t1 + Duration::from_secs(2);
        assert!(s.ensure(t2, &mut log), "the subscription made now asks for a look");
        assert!(s.fd() >= 0 && s.due_ms(t2).is_none());
        // a broken socket: closed, subscribed again after the backoff
        s.broke(t2, &mut log);
        assert_eq!((s.fd(), s.due_ms(t2)), (-1, Some(4000)));
        assert!(s.ensure(t2 + Duration::from_secs(4), &mut log));
        // policy off: closed, and the next on starts over now
        s.reset(t2);
        assert_eq!((s.fd(), s.due_ms(t2)), (-1, Some(0)));
        drop(log);
        assert_eq!(logs.len(), 4, "{logs:?}");
        assert!(logs[0].contains("nl80211") && logs[0].contains("失败"));
        assert!(logs[1].contains("已恢复"));
        assert!(logs[2].contains("中断"));
        assert!(logs[3].contains("已恢复"));
    }

    #[test]
    fn retry_backoff_like_netproxy() {
        // API-4: NetProxy worker.go:25-26 / workerRetryDelay (transient): 1 min doubling, 1 h cap
        let s = |n| retry_delay(n).as_secs();
        assert_eq!([s(0), s(1), s(2), s(3), s(6), s(7), s(8), s(u32::MAX)], [60, 60, 120, 240, 1920, 3600, 3600, 3600]);
        let mut p = Pending::default();
        assert_eq!(p, Pending { first: true, attempt: 0, switch: false });
        assert_eq!(p.poll_ms(), -1);
        // the switch failed: pending, the first pass's default kept, the switch owed
        p.done(Outcome::SwitchFailed);
        assert_eq!(p, Pending { first: true, attempt: 1, switch: true });
        assert_eq!(p.poll_ms(), 60_000);
        p.done(Outcome::SwitchFailed);
        assert_eq!(p.poll_ms(), 120_000);
        // settled: nothing pending, back to waiting for events only
        p.done(Outcome::Settled);
        assert_eq!(p, Pending { first: false, attempt: 0, switch: false });
        assert_eq!(p.poll_ms(), -1);
        p.attempt = u32::MAX;
        p.done(Outcome::LockBusy);
        assert_eq!(p.attempt, u32::MAX);
        assert_eq!(p.poll_ms(), 3_600_000);
    }

    #[test]
    fn lock_busy_retries_the_judgment_not_the_switch() {
        // fix14 #6: a busy lock owes no switch (the retry only judges again); a failed switch
        // stays owed across a later busy lock, and only Settled clears it
        let mut p = Pending::default();
        p.done(Outcome::LockBusy);
        assert_eq!(p, Pending { first: true, attempt: 1, switch: false });
        assert_eq!(p.poll_ms(), 60_000);
        p.done(Outcome::LockBusy);
        assert_eq!(p, Pending { first: true, attempt: 2, switch: false });
        p.done(Outcome::SwitchFailed);
        p.done(Outcome::LockBusy);
        assert_eq!(p, Pending { first: true, attempt: 4, switch: true });
        p.done(Outcome::Settled);
        assert_eq!(p, Pending { first: false, attempt: 0, switch: false });
    }

    #[test]
    fn lock_busy_pass_is_lock_busy() {
        // fix14 #6: the lock held elsewhere: LockBusy, nothing judged or switched (state untouched)
        let d = std::env::temp_dir().join(format!("concordd-wifipolicy-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = Paths::at(d.clone(), |_, v| std::path::PathBuf::from(v));
        std::fs::create_dir_all(&p.run).unwrap();
        let st = State { policy_direct: true, note: "n".into(), ..State::default() };
        st.save(&p.run);
        // run/api.lock held by another live concordd (r13 http-review #3: a holder must be a
        // concordd, util.rs lock_left_behind; pid 1 used to stand in for it): a copy of sleep as
        // the installed bin/concordd
        std::fs::create_dir_all(d.join("bin")).unwrap();
        let sleep = ["/bin/sleep", "/usr/bin/sleep"].into_iter().find(|s| std::path::Path::new(s).exists()).unwrap();
        std::fs::copy(sleep, p.bin("concordd")).unwrap();
        let mut holder = std::process::Command::new(p.bin("concordd")).arg("30").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        std::fs::create_dir_all(p.run.join("api.lock")).unwrap();
        std::fs::write(p.run.join("api.lock/pid"), format!("{}\n", holder.id())).unwrap();
        assert_eq!(evaluate_within(&p, false, true, Duration::ZERO), Outcome::LockBusy);
        assert_eq!(State::load(&p.run), st);
        assert!(p.run.join("api.lock").is_dir());
        let _ = holder.kill();
        let _ = holder.wait();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn evaluate_retry_settles_and_clears_the_failure_note() {
        // API-4: a pass left pending (a failed switch) is retried even though the decision did
        // not change; with no core running the switch is saved for the next start: settled.
        let d = std::env::temp_dir().join(format!("concordd-wifipolicy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = Paths::at(d.clone(), |_, v| std::path::PathBuf::from(v));
        std::fs::create_dir_all(&p.run).unwrap();
        let st = State {
            policy_direct: true, note: "切换核心模式失败：x（稍后重试）".into(), ..State::default()
        };
        st.save(&p.run);
        // policy off (no settings.ini): the default mode is wanted
        assert_eq!(evaluate(&p, false, true), Outcome::Settled);
        let st = State::load(&p.run);
        assert!(!st.policy_direct);
        assert_eq!(st.note, "");
        // nothing pending and nothing changed: settled without a switch
        assert_eq!(evaluate(&p, false, false), Outcome::Settled);
        // the decision unchanged but a switch still pending: retried (the retry branch), settled
        let st = State { note: "切换核心模式失败：x（稍后重试）".into(), ..State::default() };
        st.save(&p.run);
        assert_eq!(evaluate(&p, false, true), Outcome::Settled);
        assert_eq!(State::load(&p.run).note, "");
        let _ = std::fs::remove_dir_all(&d);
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
