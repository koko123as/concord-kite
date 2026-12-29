//! Loading the eBPF object, filling its maps, attaching/detaching the tc programs.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use aya::maps::{lpm_trie::Key, Array, ArrayOfMaps, HashMap, InnerMap, LpmTrie, MapData, PerCpuArray};
use aya::programs::tc::{
    self, NlOptions, SchedClassifierLink, SchedClassifierLinkId, TcAttach, TcAttachType, TcHandle,
};
use aya::programs::{Link as _, ProgramError, SchedClassifier};
use aya::{Ebpf, EbpfLoader};
use core_ebpf_common::{
    stat, Config, Ipv4Bytes, Ipv6Bytes, ALL_PROGS, DIRECT_FLAGS, DIRECT_MAX, MAP_CONFIG, MAP_DIRECT4, MAP_DIRECT6,
    MAP_LOCAL, MAP_LOCAL6, MAP_STATS, MAP_UID, PROG_DN_ETH, PROG_DN_ETH6, PROG_DN_RAWIP, PROG_DN_RAWIP6,
    PROG_EGRESS_ETH, PROG_EGRESS_ETH_U, PROG_EGRESS_ETH_U6, PROG_EGRESS_RAWIP, PROG_EGRESS_RAWIP_U,
    PROG_EGRESS_RAWIP_U6, PROG_LO_INGRESS, PROG_LO_INGRESS6,
};
use core_ebpf_common::{CGROUP_PROGS, MAP_SOCK, PROG_EGRESS_ETH_C, PROG_EGRESS_RAWIP_C, SOCK_MAX};

use crate::cidr::{Cidr4, Cidr6};
use crate::netlink::{Filter, Link, Nl, TC_PARENT_EGRESS, TC_PARENT_INGRESS};
use crate::{log, Fail};

pub static BPF_OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/core-ebpf.bpf.o"));

/// tc filter handle used for every kited filter (ours are recognised by program name).
pub const TC_HANDLE: u32 = 0x4b49;
/// The programs every run needs: without them nothing is steered (exit 4 when rejected).
pub const BASE_PROGS: [&str; 3] = [PROG_EGRESS_ETH, PROG_EGRESS_RAWIP, PROG_LO_INGRESS];
/// Uplink egress programs (any of them may be on an uplink, depending on the features).
pub const EGRESS_PROGS: [&str; 8] = [
    PROG_EGRESS_ETH_C,
    PROG_EGRESS_RAWIP_C,
    PROG_EGRESS_ETH,
    PROG_EGRESS_RAWIP,
    PROG_EGRESS_ETH_U,
    PROG_EGRESS_RAWIP_U,
    PROG_EGRESS_ETH_U6,
    PROG_EGRESS_RAWIP_U6,
];
/// Downstream ingress programs.
pub const DN_PROGS: [&str; 4] = [PROG_DN_ETH, PROG_DN_RAWIP, PROG_DN_ETH6, PROG_DN_RAWIP6];

/// The optional features a run wants (from the command line).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wants {
    pub uid: bool,
    pub v6: bool,
    pub shared: bool,
    /// `local-plane: cgroup`: the cgroup hooks decide the phone's own sockets, the `_c` uplink
    /// programs steer what they chose (experimental; no fallback to the tc plane)
    pub cgroup: bool,
}

/// Whether a feature's programs are in place: not wanted, loaded (attached as needed), or
/// rejected by the verifier / the kernel (text of the first error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ready {
    Off,
    Ok,
    Failed(String),
}

impl Ready {
    pub fn ok(&self) -> bool {
        matches!(self, Ready::Ok)
    }
}

/// Per-program load results of one `load()`.
pub type LoadResults = BTreeMap<&'static str, Result<(), String>>;

/// Ok when every program in `names` loaded, else the first error.
fn all_loaded(r: &LoadResults, names: &[&str]) -> Result<(), String> {
    for n in names {
        match r.get(n) {
            Some(Ok(())) => {}
            Some(Err(e)) => return Err(e.clone()),
            None => return Err(format!("{n} missing from the object")),
        }
    }
    Ok(())
}

/// The programs a run attaches, picked from what loaded: the uplink variant with every wanted
/// feature that passed the verifier, the matching lo program and the downstream program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub egress_eth: &'static str,
    pub egress_rawip: &'static str,
    pub lo: &'static str,
    /// downstream ingress programs (hotspot feature ready)
    pub dn: Option<(&'static str, &'static str)>,
    pub uid: Ready,
    pub v6: Ready,
    pub shared: Ready,
    /// hotspot clients' IPv6 (needs the IPv6 feature and the `_6` downstream programs)
    pub shared6: Ready,
    /// the cgroup plane's programs (hooks + `_c` uplink programs); Failed = the plane cannot run
    pub cgroup: Ready,
}

/// Pick programs for `w` from the load results. A feature whose programs were rejected is
/// switched off on its own; the others go on (IPv6 needs `_u6` + lo6, per-app `_u` or `_u6`).
pub fn choose(w: Wants, r: &LoadResults) -> Choice {
    if w.cgroup {
        return choose_cgroup(w, r);
    }
    let u6 = all_loaded(r, &[PROG_EGRESS_ETH_U6, PROG_EGRESS_RAWIP_U6, PROG_LO_INGRESS6]);
    let u = all_loaded(r, &[PROG_EGRESS_ETH_U, PROG_EGRESS_RAWIP_U]);
    let v6_ok = w.v6 && u6.is_ok();
    let (egress_eth, egress_rawip) = if v6_ok {
        (PROG_EGRESS_ETH_U6, PROG_EGRESS_RAWIP_U6)
    } else if w.uid && u.is_ok() {
        (PROG_EGRESS_ETH_U, PROG_EGRESS_RAWIP_U)
    } else {
        (PROG_EGRESS_ETH, PROG_EGRESS_RAWIP)
    };
    let uid = match (w.uid, egress_eth != PROG_EGRESS_ETH, &u) {
        (false, _, _) => Ready::Off,
        (true, true, _) => Ready::Ok,
        (true, false, Err(e)) => Ready::Failed(e.clone()),
        (true, false, Ok(())) => Ready::Failed("per-app program not attached".into()),
    };
    let v6 = match (w.v6, &u6) {
        (false, _) => Ready::Off,
        (true, Ok(())) => Ready::Ok,
        (true, Err(e)) => Ready::Failed(e.clone()),
    };
    with_downstream(w, r, egress_eth, egress_rawip, v6_ok, uid, v6, Ready::Off)
}

/// `choose` for the cgroup plane: the `_c` uplink programs and the four hooks are required
/// (`cgroup` Failed otherwise: `Steer::new` refuses to start, no fallback to the tc plane).
/// Per-app selection is done by the hooks (calling process's uid); IPv6 needs lo6.
fn choose_cgroup(w: Wants, r: &LoadResults) -> Choice {
    let c = all_loaded(r, &[PROG_EGRESS_ETH_C, PROG_EGRESS_RAWIP_C]).and_then(|_| all_loaded(r, &CGROUP_PROGS));
    let lo6 = all_loaded(r, &[PROG_LO_INGRESS6]);
    let v6_ok = w.v6 && c.is_ok() && lo6.is_ok();
    let uid = match (w.uid, &c) {
        (false, _) => Ready::Off,
        (true, Ok(())) => Ready::Ok,
        (true, Err(e)) => Ready::Failed(e.clone()),
    };
    let v6 = match (w.v6, c.as_ref().and(lo6.as_ref())) {
        (false, _) => Ready::Off,
        (true, Ok(())) => Ready::Ok,
        (true, Err(e)) => Ready::Failed(e.clone()),
    };
    let cgroup = match &c {
        Ok(()) => Ready::Ok,
        Err(e) => Ready::Failed(e.clone()),
    };
    with_downstream(w, r, PROG_EGRESS_ETH_C, PROG_EGRESS_RAWIP_C, v6_ok, uid, v6, cgroup)
}

/// The rest of a `Choice`: lo and the downstream (hotspot) programs, the same on both planes.
#[allow(clippy::too_many_arguments)]
fn with_downstream(
    w: Wants,
    r: &LoadResults,
    egress_eth: &'static str,
    egress_rawip: &'static str,
    v6_ok: bool,
    uid: Ready,
    v6: Ready,
    cgroup: Ready,
) -> Choice {
    let dn4 = all_loaded(r, &[PROG_DN_ETH, PROG_DN_RAWIP]);
    let dn6 = all_loaded(r, &[PROG_DN_ETH6, PROG_DN_RAWIP6]);
    let (dn, shared, shared6) = if !w.shared {
        (None, Ready::Off, Ready::Off)
    } else if v6_ok && dn6.is_ok() {
        (Some((PROG_DN_ETH6, PROG_DN_RAWIP6)), Ready::Ok, Ready::Ok)
    } else if dn4.is_ok() {
        let s6 = match (v6_ok, &dn6) {
            (false, _) => Ready::Off,
            (true, Err(e)) => Ready::Failed(e.clone()),
            (true, Ok(())) => Ready::Off,
        };
        (Some((PROG_DN_ETH, PROG_DN_RAWIP)), Ready::Ok, s6)
    } else {
        (None, Ready::Failed(dn4.err().unwrap_or_default()), Ready::Off)
    };
    Choice {
        egress_eth,
        egress_rawip,
        lo: if v6_ok { PROG_LO_INGRESS6 } else { PROG_LO_INGRESS },
        dn,
        uid,
        v6,
        shared,
        shared6,
        cgroup,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Eth,
    Rawip,
}

impl Kind {
    /// ARPHRD_ETHER (1) has a 14-byte MAC header at tc egress; rmnet (ARPHRD_RAWIP 519) and
    /// ccmni (ARPHRD_NONE/PPP) start at the IP header.
    pub fn from_hwtype(t: u16) -> Self {
        if t == 1 {
            Kind::Eth
        } else {
            Kind::Rawip
        }
    }
}

impl Choice {
    pub fn egress(&self, k: Kind) -> &'static str {
        match k {
            Kind::Eth => self.egress_eth,
            Kind::Rawip => self.egress_rawip,
        }
    }
    pub fn downstream(&self, k: Kind) -> Option<&'static str> {
        self.dn.map(|(e, r)| if k == Kind::Eth { e } else { r })
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Attached {
    pub ifname: String,
    pub ifindex: u32,
    pub kind: Kind,
    pub prio: u16,
    /// program name on the hook (empty in a state file of an older kited: the base program)
    #[serde(default)]
    pub prog: String,
}

impl Attached {
    /// The program on the uplink's egress (older state files: the base program for its kind).
    pub fn egress_prog(&self) -> String {
        if !self.prog.is_empty() {
            return self.prog.clone();
        }
        match self.kind {
            Kind::Eth => PROG_EGRESS_ETH.into(),
            Kind::Rawip => PROG_EGRESS_RAWIP.into(),
        }
    }
}

pub struct Steer {
    bpf: Ebpf,
    /// programs picked for this run's features
    pub choice: Choice,
    links: BTreeMap<String, (Attached, SchedClassifierLinkId)>,
    /// downstream (hotspot / USB tethering) ingress attachments
    dn: BTreeMap<String, (Attached, SchedClassifierLinkId)>,
    lo_link: Option<(u32, SchedClassifierLinkId)>,
    /// lo's ifindex once lo was attached: lo ingress is wanted for the whole run, so a failed
    /// re-attach is retried on every resync (losing it means every steered packet gets an RST)
    want_lo: Option<u32>,
    prio: u16,
    /// Filters the kernel dropped and kited put back (shown in the log).
    reattached: u64,
    /// The direct-trie generation slot 0 of KITED_DIRECT4 / KITED_DIRECT6 points at. Holding the
    /// fd keeps a generation to put back if the other family's swap fails; dropping it after a
    /// swap releases the old trie (the kernel frees it once no slot and no fd refer to it).
    direct4: Option<Trie4>,
    direct6: Option<Trie6>,
    /// the cgroup plane's hooks (empty on the tc plane)
    cg: crate::cgroup::Links,
}

/// One generation of a direct trie (created standalone, then put into the outer slot).
pub type Trie4 = LpmTrie<MapData, Ipv4Bytes, u8>;
pub type Trie6 = LpmTrie<MapData, Ipv6Bytes, u8>;

/// Refuse a list the trie cannot hold before creating anything (checked again by the kernel).
pub fn direct_fits(v4: usize, v6: usize) -> Result<(), String> {
    for (fam, n) in [("IPv4", v4), ("IPv6", v6)] {
        if n > DIRECT_MAX as usize {
            return Err(format!("{n} direct {fam} networks exceed the table limit {DIRECT_MAX}"));
        }
    }
    Ok(())
}

/// Create and fill a new generation of both direct tries. Nothing in the kernel points at them
/// yet, so a failure here leaves the running data plane untouched.
/// Each entry carries why it is direct (`DIRECT_ALWAYS` / `DIRECT_CN`, see cnx.rs).
fn build_direct(v4: &[(Cidr4, u8)], v6: &[(Cidr6, u8)]) -> Result<(Trie4, Trie6), Fail> {
    direct_fits(v4.len(), v6.len()).map_err(Fail::Error)?;
    let mut t4 = Trie4::create(DIRECT_MAX, DIRECT_FLAGS).map_err(|e| fail("creating the IPv4 direct trie", &e))?;
    for (c, v) in v4 {
        t4.insert(&Key::new(c.len as u32, c.addr.octets()), v, 0).map_err(|e| fail(&format!("direct {c}"), &e))?;
    }
    let mut t6 = Trie6::create(DIRECT_MAX, DIRECT_FLAGS).map_err(|e| fail("creating the IPv6 direct trie", &e))?;
    for (c, v) in v6 {
        t6.insert(&Key::new(c.len as u32, c.addr.octets()), v, 0).map_err(|e| fail(&format!("direct {c}"), &e))?;
    }
    Ok((t4, t6))
}

/// Point slot 0 of the outer map `outer` at `inner` (one atomic pointer swap in the kernel).
fn set_slot<V: InnerMap>(bpf: &mut Ebpf, outer: &str, inner: &V) -> Result<(), Fail> {
    let mut m: ArrayOfMaps<&mut MapData, V> =
        ArrayOfMaps::try_from(bpf.map_mut(outer).ok_or_else(|| Fail::Error(format!("{outer} map missing")))?)
            .map_err(|e| fail(outer, &e))?;
    m.set(0, inner, 0).map_err(|e| fail(&format!("{outer} slot"), &e))
}

fn hook_name(hook: TcAttachType) -> &'static str {
    match hook {
        TcAttachType::Ingress => "ingress",
        _ => "egress",
    }
}

fn parent_of(hook: TcAttachType) -> u32 {
    match hook {
        TcAttachType::Ingress => TC_PARENT_INGRESS,
        _ => TC_PARENT_EGRESS,
    }
}

/// The filters on one clsact hook, as the kernel has them right now.
fn kernel_filters(ifindex: u32, hook: TcAttachType) -> Option<Vec<Filter>> {
    Nl::open().ok()?.filters(ifindex, parent_of(hook)).ok()
}

/// One of our filters: a bpf filter with one of our program names, or any bpf filter in our
/// handle (0x4b49) — the slot is ours whatever program sits in it.
fn is_ours(f: &Filter) -> bool {
    f.kind == "bpf" && (f.handle == TC_HANDLE || f.name.as_deref().is_some_and(|n| ALL_PROGS.contains(&n)))
}

/// Our filters on one hook that must go before we attach there (by (prio, handle), whatever
/// program they carry): every filter in our slot (prio, 0x4b49), and every filter of ours by
/// name elsewhere on the hook (an older run with another tc prio). Filters of others, the
/// per-priority header entries (handle 0) and our slot at other priorities' others stay.
///
/// r9 field bug: kited.log repeated "attach kited_egress_eth to ifindex 26 (tc prio 1): the
/// program was already attached" while `tc filter show dev wlan0 egress` had
/// kited_egress_eth_u6 at pref 1. The old code removed leftovers through aya by name and forgot
/// aya's record only in the program it was about to attach; a record of the slot held by
/// another of our programs (the other variant of a feature choice, a rebuild) or a filter whose
/// name aya did not find was never cleared, so every retry failed the same way and wlan0 egress
/// stayed unsteered until a restart. Clearing the slot by (prio, handle) does not depend on
/// which program is in it.
pub fn ours_to_remove(filters: &[Filter], prio: u16) -> Vec<(u16, u32)> {
    let mut v: Vec<(u16, u32)> = filters
        .iter()
        .filter(|f| f.handle != 0 && f.kind == "bpf")
        .filter(|f| (f.prio == prio && f.handle == TC_HANDLE) || is_ours(f))
        .map(|f| (f.prio, f.handle))
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// A filter at `prio` on the hook that is not one of kited's, described for the error message.
/// The per-priority header entry (handle 0) says nothing about who owns it and is skipped.
pub fn foreign_at(ifindex: u32, hook: TcAttachType, prio: u16) -> Option<String> {
    let fs = kernel_filters(ifindex, hook)?;
    fs.iter()
        .filter(|f| f.prio == prio && (f.handle != 0 || f.kind != "bpf"))
        .find(|f| !is_ours(f))
        .map(|f| format!("{} {}", f.kind, f.name.clone().unwrap_or_else(|| format!("handle {:#x}", f.handle))))
}

/// Is `prog` attached on the hook right now (kernel view)? None when the dump failed.
pub fn present(ifindex: u32, hook: TcAttachType, prog: &str) -> Option<bool> {
    let fs = kernel_filters(ifindex, hook)?;
    Some(fs.iter().any(|f| f.kind == "bpf" && f.name.as_deref() == Some(prog)))
}

/// The id aya gives the netlink link of a kited filter: (ifindex, parent, priority, handle).
/// aya keeps every link it attached under this id until it is detached through aya; a second
/// attach with the same id fails with `ProgramError::AlreadyAttached` even when the kernel has
/// long dropped the filter (clsact deleted by the Wi-Fi HAL/netd on an AP switch).
pub fn link_id(ifindex: u32, hook: TcAttachType, prio: u16) -> SchedClassifierLinkId {
    let l = SchedClassifierLink::attached(ifindex, hook.into(), prio, TcHandle::from(TC_HANDLE), None)
        .expect("an ifindex needs no lookup");
    let id = l.id();
    // dropping a SchedClassifierLink sends a netlink detach; this one only names an id
    std::mem::forget(l);
    id
}

pub(crate) fn os_err(e: &(dyn std::error::Error + 'static)) -> Option<i32> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<io::Error>() {
            if let Some(c) = io.raw_os_error() {
                return Some(c);
            }
        }
        if let Some(tc::TcError::NetlinkError(n)) = err.downcast_ref::<tc::TcError>() {
            if let Some(c) = n.raw_os_error() {
                return Some(c);
            }
        }
        cur = err.source();
    }
    None
}

/// Map an aya error to an exit-code class, keeping its full text.
pub fn fail(what: &str, e: &(dyn std::error::Error + 'static)) -> Fail {
    let mut msg = format!("{what}: {e}");
    let mut src = e.source();
    while let Some(s) = src {
        msg.push_str(&format!(": {s}"));
        src = s.source();
    }
    match os_err(e) {
        Some(libc::EPERM) | Some(libc::EACCES) => Fail::Perm(msg),
        Some(libc::EINVAL) | Some(libc::ENOTSUP) | Some(libc::ENOSYS) => Fail::Unsupported(msg),
        _ => Fail::Error(msg),
    }
}

/// Where `load` keeps the whole verifier log of a rejected program (`verifier-<prog>.log`; set
/// to the run dir by `up` / `probe`). The event and kited.log only carry a shortened copy.
pub static VERIFIER_LOG_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// The first `head` and last `tail` bytes of a long message (on char boundaries), with the path
/// of the file holding all of it.
pub fn shorten(m: &str, head: usize, tail: usize, full: Option<&std::path::Path>) -> String {
    if m.len() <= head + tail + 20 {
        return m.to_string();
    }
    let mut h = head;
    while !m.is_char_boundary(h) {
        h -= 1;
    }
    let mut t = m.len() - tail;
    while !m.is_char_boundary(t) {
        t += 1;
    }
    match full {
        Some(f) => format!("{} … [{} bytes cut; whole log: {}] … {}", &m[..h], t - h, f.display(), &m[t..]),
        None => format!("{} … [{} bytes cut] … {}", &m[..h], t - h, &m[t..]),
    }
}

/// Keep (or, after a successful load, remove) the whole verifier log of `prog`.
fn keep_verifier_log(prog: &str, msg: Option<&str>) -> Option<std::path::PathBuf> {
    let dir = VERIFIER_LOG_DIR.get()?;
    let f = dir.join(format!("verifier-{prog}.log"));
    match msg {
        Some(m) => {
            let _ = std::fs::create_dir_all(dir);
            std::fs::write(&f, format!("{m}\n")).ok().map(|_| f)
        }
        None => {
            let _ = std::fs::remove_file(&f);
            None
        }
    }
}

/// Load (and verify) every program, each on its own: a rejected base program fails the whole
/// load (nothing could be steered); a rejected feature program is only recorded, and that
/// feature stays off (see `choose`). Used by `probe` and `up`.
pub fn load() -> Result<(Ebpf, LoadResults), Fail> {
    load_with(false)
}

/// `load` for a plane: the tc plane (`cgroup` false) loads exactly what it always did (the `_c`
/// programs and the hooks stay unloaded, `KITED_SOCK` gets 1 entry); the cgroup plane also loads
/// them (their failures are recorded; `choose` turns them into `Choice::cgroup`).
pub fn load_with(cgroup: bool) -> Result<(Ebpf, LoadResults), Fail> {
    let mut bpf = EbpfLoader::new()
        .map_max_entries(MAP_SOCK, if cgroup { SOCK_MAX } else { 1 })
        .load(BPF_OBJ)
        .map_err(|e| fail("loading eBPF object", &e))?;
    let mut res = LoadResults::new();
    for name in ALL_PROGS {
        if !cgroup && (name == PROG_EGRESS_ETH_C || name == PROG_EGRESS_RAWIP_C) {
            continue;
        }
        let r = (|| -> Result<(), Fail> {
            let p: &mut SchedClassifier = bpf
                .program_mut(name)
                .ok_or_else(|| Fail::Error(format!("program {name} missing from object")))?
                .try_into()
                .map_err(|e| fail(name, &e))?;
            p.load().map_err(|e| fail(&format!("verifier rejected {name}"), &e))
        })();
        match r {
            Ok(()) => {
                keep_verifier_log(name, None);
                res.insert(name, Ok(()));
            }
            Err(e) => {
                // the verifier log is long: kept whole in a file; its start and tail (which
                // say what failed) go into the event and the log
                let full = keep_verifier_log(name, Some(e.msg()));
                if BASE_PROGS.contains(&name) {
                    return Err(e);
                }
                res.insert(name, Err(shorten(e.msg(), 300, 600, full.as_deref())));
            }
        }
    }
    if cgroup {
        for (name, r) in crate::cgroup::load_progs(&mut bpf) {
            let r = r.map_err(|m| {
                let full = keep_verifier_log(name, Some(&m));
                shorten(&m, 300, 600, full.as_deref())
            });
            if r.is_ok() {
                keep_verifier_log(name, None);
            }
            res.insert(name, r);
        }
    }
    Ok((bpf, res))
}

/// Add clsact to `ifindex`. Ok(true) if we created it, Ok(false) if it already existed.
pub fn ensure_clsact(ifindex: u32) -> Result<bool, Fail> {
    match tc::qdisc_add_clsact(ifindex) {
        Ok(()) => Ok(true),
        Err(e) if os_err(&e) == Some(libc::EEXIST) => Ok(false),
        Err(tc::TcError::AlreadyAttached) => Ok(false),
        Err(e) => Err(fail("adding clsact qdisc", &e)),
    }
}

/// Remove every kited filter (matched by program name, so Android's filters are never touched)
/// from egress and ingress of `ifindex` (lo, downstream interfaces). Returns how many it removed.
pub fn detach_by_name(ifindex: u32) -> usize {
    let mut n = 0;
    for hook in [TcAttachType::Egress, TcAttachType::Ingress] {
        for name in ALL_PROGS {
            if tc::qdisc_detach_program(ifindex, TcHandle::from(hook), name).is_ok() {
                n += 1;
            }
        }
    }
    n
}

impl Steer {
    pub fn new(
        cfg: Config,
        bypass: &[(Cidr4, u8)],
        bypass6: &[(Cidr6, u8)],
        prio: u16,
        wants: Wants,
    ) -> Result<Self, Fail> {
        let (bpf, res) = load_with(wants.cgroup)?;
        let choice = choose(wants, &res);
        if let Ready::Failed(e) = &choice.cgroup {
            return Err(Fail::Unsupported(format!(
                "ebpf.local-plane cgroup: its eBPF programs were rejected ({e}); not falling back to tc"
            )));
        }
        let mut s = Self {
            bpf,
            choice,
            links: BTreeMap::new(),
            dn: BTreeMap::new(),
            lo_link: None,
            want_lo: None,
            prio,
            reattached: 0,
            direct4: None,
            direct6: None,
            cg: crate::cgroup::Links::default(),
        };
        s.set_direct(bypass, bypass6)?;
        s.set_config(cfg)?;
        Ok(s)
    }

    pub fn set_config(&mut self, cfg: Config) -> Result<(), Fail> {
        let mut a: Array<&mut MapData, Config> =
            Array::try_from(self.bpf.map_mut(MAP_CONFIG).ok_or_else(|| Fail::Error("config map missing".into()))?)
                .map_err(|e| fail("config map", &e))?;
        a.set(0, &cfg, 0).map_err(|e| fail("writing config", &e))
    }

    /// Replace the KITED_LOCAL set with `addrs`.
    pub fn set_local(&mut self, addrs: &BTreeSet<Ipv4Addr>) -> Result<(), Fail> {
        let mut h: HashMap<&mut MapData, u32, u8> =
            HashMap::try_from(self.bpf.map_mut(MAP_LOCAL).ok_or_else(|| Fail::Error("local map missing".into()))?)
                .map_err(|e| fail("local map", &e))?;
        let want: BTreeSet<u32> = addrs.iter().map(|a| u32::from_ne_bytes(a.octets())).collect();
        let have: Vec<u32> = h.keys().filter_map(Result::ok).collect();
        for k in have.iter().filter(|k| !want.contains(k)) {
            let _ = h.remove(k);
        }
        for k in &want {
            h.insert(k, &1, 0).map_err(|e| fail("local map insert", &e))?;
        }
        Ok(())
    }

    /// Replace the KITED_LOCAL6 set with `addrs`.
    pub fn set_local6(&mut self, addrs: &BTreeSet<Ipv6Addr>) -> Result<(), Fail> {
        let mut h: HashMap<&mut MapData, [u8; 16], u8> =
            HashMap::try_from(self.bpf.map_mut(MAP_LOCAL6).ok_or_else(|| Fail::Error("local6 map missing".into()))?)
                .map_err(|e| fail("local6 map", &e))?;
        let want: BTreeSet<[u8; 16]> = addrs.iter().map(|a| a.octets()).collect();
        let have: Vec<[u8; 16]> = h.keys().filter_map(Result::ok).collect();
        for k in have.iter().filter(|k| !want.contains(*k)) {
            let _ = h.remove(k);
        }
        for k in &want {
            h.insert(k, &1, 0).map_err(|e| fail("local6 map insert", &e))?;
        }
        Ok(())
    }

    /// Replace the KITED_UID map with `uids` (uid -> U_* bits).
    pub fn set_uids(&mut self, uids: &BTreeMap<u32, u8>) -> Result<(), Fail> {
        let mut h: HashMap<&mut MapData, u32, u8> =
            HashMap::try_from(self.bpf.map_mut(MAP_UID).ok_or_else(|| Fail::Error("uid map missing".into()))?)
                .map_err(|e| fail("uid map", &e))?;
        let have: Vec<u32> = h.keys().filter_map(Result::ok).collect();
        for k in have.iter().filter(|k| !uids.contains_key(k)) {
            let _ = h.remove(k);
        }
        for (k, v) in uids {
            h.insert(k, v, 0).map_err(|e| fail("uid map insert", &e))?;
        }
        Ok(())
    }

    /// Pin the stats and config maps so `status` can read them from another process.
    pub fn pin(&mut self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        for name in [MAP_STATS, MAP_CONFIG] {
            let path = dir.join(name);
            let _ = std::fs::remove_file(&path);
            let m = self.bpf.map(name).ok_or_else(|| format!("{name} missing"))?;
            m.pin(&path).map_err(|e| format!("pin {}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Drop aya's record of a link whose filter the kernel already removed (deleted clsact,
    /// deleted filter, device gone), WITHOUT sending a netlink detach: the (prio, handle) slot
    /// may by now hold a filter we did not put there, and there is nothing of ours left to
    /// remove. Without this, aya keeps the stale link and every re-attach with the same id
    /// fails with "the program was already attached" (r8-fix25: no steering after a Wi-Fi AP
    /// switch until kited was restarted). Returns whether aya still had it.
    fn forget_link(&mut self, prog: &str, id: SchedClassifierLinkId) -> bool {
        let Some(p) = self.bpf.program_mut(prog) else { return false };
        let Ok(p) = <&mut SchedClassifier>::try_from(p) else { return false };
        match p.take_link(id) {
            Ok(link) => {
                // a netlink link (TcAttach::Netlink) owns no fd: forgetting it leaks nothing
                std::mem::forget(link);
                true
            }
            Err(_) => false,
        }
    }

    /// Times a filter someone removed was put back.
    pub fn reattached(&self) -> u64 {
        self.reattached
    }

    /// Install a new generation of the direct tries (start and reload): build and fill both new
    /// tries, swap the IPv4 slot, swap the IPv6 slot, then drop the old generation. All or
    /// nothing: a build failure changes nothing, and when the IPv6 swap fails the previous IPv4
    /// generation is put back. (On the very first fill there is no previous generation; a failure
    /// then fails `Steer::new` and nothing is attached.)
    pub fn set_direct(&mut self, v4: &[(Cidr4, u8)], v6: &[(Cidr6, u8)]) -> Result<(), Fail> {
        let (n4, n6) = build_direct(v4, v6)?;
        set_slot(&mut self.bpf, MAP_DIRECT4, &n4)?;
        if let Err(e) = set_slot(&mut self.bpf, MAP_DIRECT6, &n6) {
            if let Some(old) = &self.direct4 {
                if let Err(e2) = set_slot(&mut self.bpf, MAP_DIRECT4, old) {
                    log!("direct tables: putting the previous IPv4 generation back failed: {}", e2.msg());
                }
            }
            return Err(e);
        }
        // the slots point at the new generation: dropping the old fds releases the old tries
        self.direct4 = Some(n4);
        self.direct6 = Some(n6);
        Ok(())
    }

    /// Make our slot on a hook free before attaching: forget aya's record of the slot in every
    /// program of ours (not only the one we attach: the record may belong to the other variant),
    /// then delete our filters from the kernel by (prio, handle) (`ours_to_remove`). Filters of
    /// others are never touched. Returns how many kernel filters it removed.
    fn clear_slot(&mut self, ifindex: u32, hook: TcAttachType) -> usize {
        let prio = self.prio;
        for p in ALL_PROGS {
            if self.forget_link(p, link_id(ifindex, hook, prio)) {
                log!("forgot aya's record of {p} on ifindex {ifindex} {}", hook_name(hook));
            }
        }
        let Some(fs) = kernel_filters(ifindex, hook) else { return 0 };
        let mut n = 0;
        for (prio, handle) in ours_to_remove(&fs, self.prio) {
            let name = fs
                .iter()
                .find(|f| f.prio == prio && f.handle == handle)
                .and_then(|f| f.name.clone())
                .unwrap_or_default();
            // dropping a link that names the slot sends the netlink delete for exactly that slot
            match SchedClassifierLink::attached(ifindex, hook.into(), prio, TcHandle::from(handle), None) {
                Ok(l) => {
                    drop(l);
                    n += 1;
                    log!(
                        "removed our {name} filter (prio {prio}, handle {handle:#x}) from ifindex {ifindex} {}",
                        hook_name(hook)
                    );
                }
                Err(e) => log!("removing {name} from ifindex {ifindex}: {e}"),
            }
        }
        n
    }

    fn attach_one(
        &mut self,
        prog: &str,
        ifindex: u32,
        hook: TcAttachType,
    ) -> Result<(SchedClassifierLinkId, u16), Fail> {
        let prio = self.prio;
        // Refuse a priority someone else already uses on this hook: two filters at one priority
        // share a tcf_proto and their order is up to the kernel, so whoever runs first would own
        // the packet. That is another transparent proxy (or tool) we must not fight with.
        if let Some(other) = foreign_at(ifindex, hook, prio) {
            return Err(Fail::Conflict(format!(
                "tc priority {prio} on ifindex {ifindex} {} is already used by another filter ({other}); \
                 stop the other transparent proxy or pick another EBPF_TC_PRIO",
                hook_name(hook)
            )));
        }
        let p: &mut SchedClassifier = self
            .bpf
            .program_mut(prog)
            .ok_or_else(|| Fail::Error(format!("{prog} missing")))?
            .try_into()
            .map_err(|e| fail(prog, &e))?;
        let attach = || TcAttach::Netlink {
            parent: hook.into(),
            options: NlOptions { priority: prio, handle: TcHandle::from(TC_HANDLE), classid: None },
        };
        let r = match p.attach(ifindex, attach()) {
            // aya still holds a link with this id from an earlier attach whose filter the kernel
            // dropped (aya attached the new filter, saw the duplicate id and detached it again):
            // forget the stale record and attach once more
            Err(ProgramError::AlreadyAttached) => {
                log!("{prog} on ifindex {ifindex} {}: aya still tracked a dropped filter; retrying", hook_name(hook));
                self.clear_slot(ifindex, hook);
                let p: &mut SchedClassifier = self
                    .bpf
                    .program_mut(prog)
                    .ok_or_else(|| Fail::Error(format!("{prog} missing")))?
                    .try_into()
                    .map_err(|e| fail(prog, &e))?;
                p.attach(ifindex, attach())
            }
            r => r,
        };
        // EEXIST: a filter of ours that we do not track sits in the slot (the kernel checks
        // before aya does): clear the slot and try once more
        let r = match r {
            Err(e) if os_err(&e) == Some(libc::EEXIST) => {
                log!(
                    "{prog} on ifindex {ifindex} {}: the slot is taken by an untracked filter; clearing it",
                    hook_name(hook)
                );
                self.clear_slot(ifindex, hook);
                let p: &mut SchedClassifier = self
                    .bpf
                    .program_mut(prog)
                    .ok_or_else(|| Fail::Error(format!("{prog} missing")))?
                    .try_into()
                    .map_err(|e| fail(prog, &e))?;
                p.attach(ifindex, attach())
            }
            r => r,
        };
        match r {
            Ok(id) => Ok((id, prio)),
            Err(e) => {
                let code = os_err(&e);
                let f = fail(&format!("attach {prog} to ifindex {ifindex} (tc prio {prio})"), &e);
                if matches!(code, Some(libc::EEXIST)) {
                    return Err(Fail::Conflict(f.msg().to_string()));
                }
                Err(f)
            }
        }
    }

    pub fn attach_lo(&mut self, lo_ifindex: u32) -> Result<(), Fail> {
        // wanted from now on, even if this attempt fails (verify_kernel retries it)
        self.want_lo = Some(lo_ifindex);
        let lo_prog = self.choice.lo;
        let (id, prio) = self.attach_one(lo_prog, lo_ifindex, TcAttachType::Ingress)?;
        log!("attached {lo_prog} to lo ingress (prio {prio})");
        self.lo_link = Some((lo_ifindex, id));
        Ok(())
    }

    /// Is the lo ingress program in place (as far as kited knows after the last verify)?
    pub fn lo_ok(&self) -> bool {
        self.want_lo.is_none() || self.lo_link.is_some()
    }

    /// Compare what we think is attached with the kernel and re-attach what someone removed
    /// (a deleted filter, or a deleted clsact qdisc that took our filters with it). Returns how
    /// many tc changes it made (for the caller's own-event suppression).
    pub fn verify_kernel(&mut self) -> usize {
        let mut changes = 0;
        let lo_prog = self.choice.lo;
        if let Some((lo, _)) = self.lo_link {
            if present(lo, TcAttachType::Ingress, lo_prog) == Some(false) {
                log!("{lo_prog} is no longer on lo ingress; re-attaching");
                // the kernel already dropped it: forget aya's link (no netlink detach)
                if let Some((_, id)) = self.lo_link.take() {
                    self.forget_link(lo_prog, id);
                }
            }
        }
        // lo is wanted but not attached (just dropped, or an earlier re-attach failed): retry
        if let (Some(lo), true) = (self.want_lo, self.lo_link.is_none()) {
            changes += 1;
            // a kited lo filter we no longer track would make the attach fail with EEXIST
            if self.clear_slot(lo, TcAttachType::Ingress) > 0 {
                log!("removed an untracked filter of ours from lo ingress");
            }
            match ensure_clsact(lo).and_then(|_| self.attach_lo(lo)) {
                Ok(()) => {
                    self.reattached += 1;
                    log!("re-attached {lo_prog} to lo ingress (re-attach #{})", self.reattached);
                }
                Err(e) => crate::log_limited!("ERROR re-attaching lo (retried on every resync): {}", e.msg()),
            }
        }
        let gone: Vec<Attached> = self
            .links
            .values()
            .filter(|(a, _)| present(a.ifindex, TcAttachType::Egress, &a.prog) == Some(false))
            .map(|(a, _)| a.clone())
            .collect();
        for a in gone {
            changes += 1;
            log!("{} is no longer on {} egress; re-attaching", a.prog, a.ifname);
            // the kernel already dropped it: forget aya's link (no netlink detach)
            if let Some((_, id)) = self.links.remove(&a.ifname) {
                self.forget_link(&a.prog, id);
            }
            match self.attach_uplink(&a.ifname, a.ifindex, a.kind) {
                Ok(()) => {
                    self.reattached += 1;
                    log!(
                        "re-attached {} to {} egress (ifindex {}, re-attach #{})",
                        a.prog,
                        a.ifname,
                        a.ifindex,
                        self.reattached
                    );
                }
                // left out of `links`: the caller's want/have diff retries it and reports it
                Err(e) => crate::log_limited!("re-attaching {}: {}", a.ifname, e.msg()),
            }
        }
        let gone: Vec<Attached> = self
            .dn
            .values()
            .filter(|(a, _)| present(a.ifindex, TcAttachType::Ingress, &a.prog) == Some(false))
            .map(|(a, _)| a.clone())
            .collect();
        for a in gone {
            changes += 1;
            log!("{} is no longer on {} ingress; re-attaching", a.prog, a.ifname);
            if let Some((_, id)) = self.dn.remove(&a.ifname) {
                self.forget_link(&a.prog, id);
            }
            match self.attach_downstream(&a.ifname, a.ifindex, a.kind) {
                Ok(()) => {
                    self.reattached += 1;
                    log!("re-attached {} to {} ingress (re-attach #{})", a.prog, a.ifname, self.reattached);
                }
                Err(e) => crate::log_limited!("re-attaching downstream {}: {}", a.ifname, e.msg()),
            }
        }
        changes
    }

    /// Forget attachments whose interface is gone, was re-created under the same name (new
    /// ifindex: the kernel dropped our filter with the old device) or changed link type, so the
    /// caller attaches the interface as it is now. Returns how many were dropped.
    pub fn forget_stale(&mut self, links: &[Link]) -> usize {
        self.forget_stale_in(links, false) + self.forget_stale_in(links, true)
    }

    fn forget_stale_in(&mut self, links: &[Link], downstream: bool) -> usize {
        let map = if downstream { &self.dn } else { &self.links };
        let stale: Vec<(Attached, String)> = map
            .values()
            .filter_map(|(a, _)| {
                let why = match links.iter().find(|l| l.name == a.ifname) {
                    None => "interface is gone".to_string(),
                    Some(l) if l.index != a.ifindex => {
                        format!("interface was re-created (ifindex {} -> {})", a.ifindex, l.index)
                    }
                    Some(l) if Kind::from_hwtype(l.hwtype) != a.kind => format!("link type changed to {}", l.hwtype),
                    Some(_) => return None,
                };
                Some((a.clone(), why))
            })
            .collect();
        for (a, why) in &stale {
            log!("{}: {why}; dropping the old attachment", a.ifname);
            if links.iter().any(|l| l.index == a.ifindex) {
                // same ifindex, other type: really detach it
                if downstream {
                    self.detach_downstream(&a.ifname);
                } else {
                    self.detach_uplink(&a.ifname);
                }
            } else {
                let rec = if downstream { self.dn.remove(&a.ifname) } else { self.links.remove(&a.ifname) };
                if let Some((_, id)) = rec {
                    // device gone: the kernel already dropped the filter; forget aya's link without
                    // a netlink detach (the old ifindex may already belong to another device)
                    self.forget_link(&a.prog, id);
                }
            }
        }
        stale.len()
    }

    pub fn attach_uplink(&mut self, ifname: &str, ifindex: u32, kind: Kind) -> Result<(), Fail> {
        if self.links.contains_key(ifname) {
            return Ok(());
        }
        // clsact is never deleted (lo included): others may share it (see README).
        ensure_clsact(ifindex)?;
        // a filter of ours we no longer track (a failed detach, a crashed run, the other variant
        // after a feature/link type change, a rebuild) would make the attach fail: clear the slot
        if self.clear_slot(ifindex, TcAttachType::Egress) > 0 {
            log!("cleared leftover filters of ours from {ifname} egress");
        }
        let prog = self.choice.egress(kind);
        let (id, prio) = self.attach_one(prog, ifindex, TcAttachType::Egress)?;
        log!("attached {prog} to {ifname} egress (ifindex {ifindex}, prio {prio})");
        self.links.insert(
            ifname.to_string(),
            (Attached { ifname: ifname.into(), ifindex, kind, prio, prog: prog.into() }, id),
        );
        Ok(())
    }

    /// Attach the downstream program to the clsact ingress of a hotspot / USB tethering interface.
    pub fn attach_downstream(&mut self, ifname: &str, ifindex: u32, kind: Kind) -> Result<(), Fail> {
        if self.dn.contains_key(ifname) {
            return Ok(());
        }
        let Some(prog) = self.choice.downstream(kind) else {
            return Err(Fail::Unsupported("hotspot programs not loaded".into()));
        };
        ensure_clsact(ifindex)?;
        if self.clear_slot(ifindex, TcAttachType::Ingress) > 0 {
            log!("cleared leftover filters of ours from {ifname} ingress");
        }
        let (id, prio) = self.attach_one(prog, ifindex, TcAttachType::Ingress)?;
        log!("attached {prog} to {ifname} ingress (hotspot/USB tethering, ifindex {ifindex}, prio {prio})");
        self.dn.insert(
            ifname.to_string(),
            (Attached { ifname: ifname.into(), ifindex, kind, prio, prog: prog.into() }, id),
        );
        Ok(())
    }

    pub fn detach_downstream(&mut self, ifname: &str) {
        let Some((a, id)) = self.dn.remove(ifname) else { return };
        let prog = a.prog.clone();
        let r = (|| -> Result<(), String> {
            let p: &mut SchedClassifier =
                self.bpf.program_mut(&prog).ok_or("missing")?.try_into().map_err(|e| format!("{e}"))?;
            p.detach(id).map_err(|e| format!("{e}"))
        })();
        match r {
            Ok(()) => log!("detached {prog} from {ifname} ingress"),
            Err(e) => log!("detach {prog} from {ifname} ingress: {e} (ignored)"),
        }
    }

    pub fn downstream_attached(&self) -> Vec<Attached> {
        self.dn.values().map(|(a, _)| a.clone()).collect()
    }

    pub fn downstream_names(&self) -> BTreeSet<String> {
        self.dn.keys().cloned().collect()
    }

    pub fn detach_uplink(&mut self, ifname: &str) {
        let Some((a, id)) = self.links.remove(ifname) else { return };
        let prog = a.prog.clone();
        let r = (|| -> Result<(), String> {
            let p: &mut SchedClassifier =
                self.bpf.program_mut(&prog).ok_or("missing")?.try_into().map_err(|e| format!("{e}"))?;
            p.detach(id).map_err(|e| format!("{e}"))
        })();
        match r {
            Ok(()) => log!("detached {prog} from {ifname}"),
            // interface already gone: the kernel dropped the filter with it
            Err(e) => log!("detach {prog} from {ifname}: {e} (ignored)"),
        }
    }

    pub fn attached(&self) -> Vec<Attached> {
        self.links.values().map(|(a, _)| a.clone()).collect()
    }

    pub fn attached_names(&self) -> BTreeSet<String> {
        self.links.keys().cloned().collect()
    }

    /// Attach the cgroup plane's hooks to the cgroup at `path` (see `cgroup::resolve`); a
    /// previous attachment is detached first.
    pub fn attach_cgroup(&mut self, path: &Path) -> Result<(), Fail> {
        self.detach_cgroup();
        self.cg = crate::cgroup::attach(&mut self.bpf, path)?;
        Ok(())
    }

    pub fn detach_cgroup(&mut self) {
        crate::cgroup::detach(&mut self.bpf, &mut self.cg);
    }

    /// Every hook of the cgroup plane is attached.
    pub fn cgroup_attached(&self) -> bool {
        self.cg.attached()
    }

    /// Detach everything this process attached (also happens implicitly on drop).
    pub fn detach_all(&mut self) {
        self.want_lo = None;
        self.detach_cgroup();
        let names: Vec<String> = self.links.keys().cloned().collect();
        for n in names {
            self.detach_uplink(&n);
        }
        let names: Vec<String> = self.dn.keys().cloned().collect();
        for n in names {
            self.detach_downstream(&n);
        }
        let lo_prog = self.choice.lo;
        if let Some((_, id)) = self.lo_link.take() {
            if let Some(p) = self.bpf.program_mut(lo_prog) {
                if let Ok(p) = <&mut SchedClassifier>::try_from(p) {
                    let _ = p.detach(id);
                }
            }
            log!("detached {lo_prog} from lo");
        }
    }
}

/// Read the pinned per-CPU stats map, summed over CPUs.
pub fn read_stats(pin_dir: &Path) -> Result<BTreeMap<&'static str, u64>, String> {
    let path = pin_dir.join(MAP_STATS);
    let data = MapData::from_pin(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let map = aya::maps::Map::PerCpuArray(data);
    let arr: PerCpuArray<_, u64> = PerCpuArray::try_from(map).map_err(|e| format!("{e}"))?;
    let mut out = BTreeMap::new();
    // a map pinned by an older kited may be shorter: show what it has
    for i in 0..stat::COUNT.min(arr.len()) {
        let v = arr.get(&i, 0).map_err(|e| format!("{e}"))?;
        out.insert(stat::NAMES[i as usize], v.iter().sum());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {

    use core_ebpf_common::{PROG_CONNECT6, PROG_SENDMSG4};

    fn res_cg(failed: &[&'static str]) -> LoadResults {
        let mut r = res(failed);
        for p in CGROUP_PROGS {
            r.insert(p, if failed.contains(&p) { Err(format!("{p} rejected")) } else { Ok(()) });
        }
        r
    }

    // local-plane: cgroup picks the `_c` uplink programs; per-app selection is the hooks' job;
    // a rejected hook or `_c` program fails the plane (no tc fallback), hotspot stays on tc
    #[test]
    fn cgroup_plane_choice() {
        let w = Wants { uid: true, v6: true, shared: true, cgroup: true };
        let c = choose(w, &res_cg(&[]));
        assert_eq!((c.egress_eth, c.egress_rawip, c.lo), (PROG_EGRESS_ETH_C, PROG_EGRESS_RAWIP_C, PROG_LO_INGRESS6));
        assert_eq!((c.uid.clone(), c.v6.clone(), c.cgroup.clone()), (Ready::Ok, Ready::Ok, Ready::Ok));
        assert_eq!(c.dn, Some((PROG_DN_ETH6, PROG_DN_RAWIP6)));
        // the tc-plane variants failing does not matter to the cgroup plane
        let c = choose(w, &res_cg(&[PROG_EGRESS_ETH_U6, PROG_EGRESS_ETH_U]));
        assert!(c.cgroup.ok() && c.uid.ok());
        // lo6 rejected: IPv6 off, the plane still runs
        let c = choose(w, &res_cg(&[PROG_LO_INGRESS6]));
        assert_eq!(c.lo, PROG_LO_INGRESS);
        assert!(matches!(c.v6, Ready::Failed(_)) && c.cgroup.ok());
        for bad in [PROG_CONNECT6, PROG_SENDMSG4, PROG_EGRESS_RAWIP_C] {
            let c = choose(w, &res_cg(&[bad]));
            assert!(matches!(&c.cgroup, Ready::Failed(e) if e.contains(bad)), "{bad}: {:?}", c.cgroup);
            assert!(matches!(c.uid, Ready::Failed(_)));
        }
        // the tc plane never picks a `_c` program and reports the cgroup plane off
        for f in [&[][..], &[PROG_EGRESS_ETH_U6][..]] {
            let c = choose(Wants { cgroup: false, ..w }, &res_cg(f));
            assert!(c.egress_eth != PROG_EGRESS_ETH_C && c.egress_rawip != PROG_EGRESS_RAWIP_C);
            assert_eq!(c.cgroup, Ready::Off);
        }
        assert!(EGRESS_PROGS.contains(&PROG_EGRESS_ETH_C) && ALL_PROGS.contains(&PROG_EGRESS_RAWIP_C));
        assert!(CGROUP_PROGS.iter().all(|p| !ALL_PROGS.contains(p)));
    }

    use super::*;

    fn filt(prio: u16, handle: u32, kind: &str, name: Option<&str>) -> Filter {
        Filter { prio, handle, kind: kind.into(), name: name.map(String::from) }
    }

    // r9 field bug: wlan0 egress had kited_egress_u6 at pref 1 while kited kept trying to attach
    // kited_egress_eth there. Whatever of ours sits in our slot is removed before the attach.
    #[test]
    fn our_slot_is_cleared_whatever_program_is_in_it() {
        let fs = vec![
            filt(1, 0, "bpf", None),
            filt(1, TC_HANDLE, "bpf", Some(PROG_EGRESS_ETH_U6)),
            filt(4, 0, "bpf", None),
            filt(4, 1, "bpf", Some("clatd_egress")),
        ];
        assert_eq!(ours_to_remove(&fs, 1), vec![(1, TC_HANDLE)]);
        // a name aya does not know (truncated, another build) in our slot: still ours
        let fs = vec![filt(1, TC_HANDLE, "bpf", Some("kited_egress_et")), filt(1, TC_HANDLE, "bpf", None)];
        assert_eq!(ours_to_remove(&fs, 1), vec![(1, TC_HANDLE)]);
    }

    #[test]
    fn others_filters_are_never_removed() {
        let fs = vec![
            filt(1, 1, "bpf", Some("netproxy_egress")),
            filt(1, TC_HANDLE, "u32", None),
            filt(2, 7, "matchall", None),
            filt(4, 1, "bpf", Some("clatd_egress")),
        ];
        assert!(ours_to_remove(&fs, 1).is_empty());
        // ... and a foreign bpf filter at our priority is a conflict, not ours
        assert!(!is_ours(&fs[0]));
        assert!(is_ours(&filt(1, TC_HANDLE, "bpf", Some("x"))));
    }

    #[test]
    fn leftovers_of_ours_at_another_priority_go_too() {
        // an older run with EBPF_TC_PRIO=3 left its filter; this run uses prio 1
        let fs = vec![filt(3, TC_HANDLE, "bpf", Some(PROG_EGRESS_ETH)), filt(5, 9, "bpf", Some(PROG_DN_ETH6))];
        assert_eq!(ours_to_remove(&fs, 1), vec![(3, TC_HANDLE), (5, 9)]);
    }

    // aya's record of the slot is forgotten in every program of ours, so a record held by the
    // other variant (eth vs eth_u6) cannot make every retry fail with AlreadyAttached
    #[test]
    fn every_variant_is_forgotten_on_a_slot_clear() {
        for p in EGRESS_PROGS.iter().chain(&DN_PROGS).chain(&[PROG_LO_INGRESS, PROG_LO_INGRESS6]) {
            assert!(ALL_PROGS.contains(p), "{p}");
        }
        let a = link_id(26, TcAttachType::Egress, 1);
        assert_eq!(a, link_id(26, TcAttachType::Egress, 1));
        assert_ne!(a, link_id(26, TcAttachType::Ingress, 1));
    }

    #[test]
    fn verifier_message_shortened_on_char_boundaries() {
        let m = format!("{}é{}", "a".repeat(299), "b".repeat(2000));
        let s = shorten(&m, 300, 600, Some(std::path::Path::new("/run/v.log")));
        assert!(s.starts_with(&"a".repeat(299)));
        assert!(s.contains("whole log: /run/v.log"));
        assert!(s.ends_with(&"b".repeat(600)));
        assert_eq!(shorten("short", 300, 600, None), "short");
    }

    // The id kited uses to forget a dropped filter must be the one aya stored at attach time:
    // the same (ifindex, hook, prio, handle) gives the same id; anything else a different one.
    // Building it touches no kernel state (no CAP_BPF/CAP_NET_ADMIN needed).
    fn res(failed: &[&'static str]) -> LoadResults {
        ALL_PROGS.iter().map(|p| (*p, if failed.contains(p) { Err(format!("{p} rejected")) } else { Ok(()) })).collect()
    }

    // Each feature falls back on its own: a rejected program never takes the others down, and a
    // run without features attaches exactly the base programs (unchanged default behaviour).
    #[test]
    fn feature_choice_per_program() {
        let none = Wants::default();
        let c = choose(none, &res(&[]));
        assert_eq!(
            (c.egress_eth, c.egress_rawip, c.lo, c.dn),
            (PROG_EGRESS_ETH, PROG_EGRESS_RAWIP, PROG_LO_INGRESS, None)
        );
        assert_eq!((c.uid, c.v6, c.shared), (Ready::Off, Ready::Off, Ready::Off));
        let all = Wants { uid: true, v6: true, shared: true, cgroup: false };
        let c = choose(all, &res(&[]));
        assert_eq!((c.egress_eth, c.lo), (PROG_EGRESS_ETH_U6, PROG_LO_INGRESS6));
        assert_eq!(c.dn, Some((PROG_DN_ETH6, PROG_DN_RAWIP6)));
        assert!(c.uid.ok() && c.v6.ok() && c.shared.ok() && c.shared6.ok());
        // IPv6 rejected: per-app and hotspot (IPv4) still on
        let c = choose(all, &res(&[PROG_LO_INGRESS6]));
        assert_eq!((c.egress_eth, c.lo), (PROG_EGRESS_ETH_U, PROG_LO_INGRESS));
        assert!(c.uid.ok() && matches!(c.v6, Ready::Failed(_)) && c.shared.ok());
        assert_eq!(c.dn, Some((PROG_DN_ETH, PROG_DN_RAWIP)));
        assert_eq!(c.shared6, Ready::Off);
        // per-app rejected (both variants): base uplink program, IPv6 off with it
        let c = choose(all, &res(&[PROG_EGRESS_ETH_U, PROG_EGRESS_RAWIP_U6]));
        assert_eq!(c.egress_eth, PROG_EGRESS_ETH);
        assert!(matches!(c.uid, Ready::Failed(_)) && matches!(c.v6, Ready::Failed(_)) && c.shared.ok());
        // hotspot rejected: uplinks unaffected
        let c = choose(all, &res(&[PROG_DN_ETH, PROG_DN_ETH6]));
        assert_eq!(c.egress_eth, PROG_EGRESS_ETH_U6);
        assert_eq!(c.dn, None);
        assert!(matches!(c.shared, Ready::Failed(_)) && c.v6.ok());
        // hotspot IPv6 program rejected: hotspot IPv4 on, its IPv6 reported
        let c = choose(all, &res(&[PROG_DN_RAWIP6]));
        assert_eq!(c.dn, Some((PROG_DN_ETH, PROG_DN_RAWIP)));
        assert!(matches!(c.shared6, Ready::Failed(_)));
        // only IPv6 wanted: the _u6 program runs without per-app selection
        let c = choose(Wants { v6: true, ..none }, &res(&[]));
        assert_eq!((c.egress_rawip, c.uid), (PROG_EGRESS_RAWIP_U6, Ready::Off));
    }

    #[test]
    fn link_id_is_stable_and_distinct() {
        assert_eq!(link_id(26, TcAttachType::Egress, 1), link_id(26, TcAttachType::Egress, 1));
        assert_ne!(link_id(26, TcAttachType::Egress, 1), link_id(27, TcAttachType::Egress, 1));
        assert_ne!(link_id(1, TcAttachType::Egress, 1), link_id(1, TcAttachType::Ingress, 1));
        assert_ne!(link_id(26, TcAttachType::Egress, 1), link_id(26, TcAttachType::Egress, 2));
    }

    #[test]
    fn direct_table_limit() {
        assert!(direct_fits(0, 0).is_ok());
        assert!(direct_fits(DIRECT_MAX as usize, DIRECT_MAX as usize).is_ok());
        assert!(direct_fits(DIRECT_MAX as usize + 1, 0).unwrap_err().contains("IPv4"));
        assert!(direct_fits(0, DIRECT_MAX as usize + 1).unwrap_err().contains("IPv6"));
    }

    #[test]
    fn direct_table_fits_geoip_cn() {
        // geoip:cn is ~9k IPv4 and a few thousand IPv6 networks merged; keep a wide margin
        assert!(DIRECT_MAX >= 65536);
        assert_eq!(DIRECT_FLAGS, 1, "LPM tries are BPF_F_NO_PREALLOC (template and generations match)");
    }
}
