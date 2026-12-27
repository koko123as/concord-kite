//! Loading the eBPF object, filling its maps, attaching/detaching the tc programs.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

use aya::maps::{lpm_trie::Key, Array, HashMap, LpmTrie, MapData, PerCpuArray};
use aya::programs::tc::{
    self, NlOptions, SchedClassifierLink, SchedClassifierLinkId, TcAttach, TcAttachType, TcHandle,
};
use aya::programs::{Link as _, ProgramError, SchedClassifier};
use aya::Ebpf;
use kited_common::{
    stat, Config, Ipv4Bytes, MAP_BYPASS, MAP_CONFIG, MAP_LOCAL, MAP_STATS, PROG_EGRESS_ETH, PROG_EGRESS_RAWIP,
    PROG_LO_INGRESS,
};

use crate::cidr::Cidr4;
use crate::netlink::{Filter, Link, Nl, TC_PARENT_EGRESS, TC_PARENT_INGRESS};
use crate::{log, Fail};

pub static BPF_OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/kited.bpf.o"));

/// tc filter handle used for every kited filter (ours are recognised by program name).
pub const TC_HANDLE: u32 = 0x4b49;
pub const ALL_PROGS: [&str; 3] = [PROG_EGRESS_ETH, PROG_EGRESS_RAWIP, PROG_LO_INGRESS];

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
    fn prog(self) -> &'static str {
        match self {
            Kind::Eth => PROG_EGRESS_ETH,
            Kind::Rawip => PROG_EGRESS_RAWIP,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Attached {
    pub ifname: String,
    pub ifindex: u32,
    pub kind: Kind,
    pub prio: u16,
}

pub struct Steer {
    bpf: Ebpf,
    links: BTreeMap<String, (Attached, SchedClassifierLinkId)>,
    lo_link: Option<(u32, SchedClassifierLinkId)>,
    /// lo's ifindex once lo was attached: lo ingress is wanted for the whole run, so a failed
    /// re-attach is retried on every resync (losing it means every steered packet gets an RST)
    want_lo: Option<u32>,
    prio: u16,
    /// Filters the kernel dropped and kited put back (shown in the log).
    reattached: u64,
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

fn is_ours(f: &Filter) -> bool {
    f.kind == "bpf" && f.name.as_deref().is_some_and(|n| ALL_PROGS.contains(&n))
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

fn os_err(e: &(dyn std::error::Error + 'static)) -> Option<i32> {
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

/// Load (and verify) every program. Used by `probe` and `up`.
pub fn load() -> Result<Ebpf, Fail> {
    let mut bpf = Ebpf::load(BPF_OBJ).map_err(|e| fail("loading eBPF object", &e))?;
    for name in ALL_PROGS {
        let p: &mut SchedClassifier = bpf
            .program_mut(name)
            .ok_or_else(|| Fail::Error(format!("program {name} missing from object")))?
            .try_into()
            .map_err(|e| fail(name, &e))?;
        p.load().map_err(|e| fail(&format!("verifier rejected {name}"), &e))?;
    }
    Ok(bpf)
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
/// from egress of `ifindex` and, for lo, ingress. Returns how many hooks had one.
pub fn detach_by_name(ifindex: u32, ingress_too: bool) -> usize {
    let mut n = 0;
    let mut hooks = vec![TcAttachType::Egress];
    if ingress_too {
        hooks.push(TcAttachType::Ingress);
    }
    for hook in hooks {
        for name in ALL_PROGS {
            if tc::qdisc_detach_program(ifindex, TcHandle::from(hook), name).is_ok() {
                n += 1;
            }
        }
    }
    n
}

impl Steer {
    pub fn new(cfg: Config, bypass: &[Cidr4], prio: u16) -> Result<Self, Fail> {
        let bpf = load()?;
        let mut s = Self { bpf, links: BTreeMap::new(), lo_link: None, want_lo: None, prio, reattached: 0 };
        {
            let mut trie: LpmTrie<&mut MapData, Ipv4Bytes, u8> =
                LpmTrie::try_from(s.bpf.map_mut(MAP_BYPASS).ok_or_else(|| Fail::Error("bypass map missing".into()))?)
                    .map_err(|e| fail("bypass map", &e))?;
            for c in bypass {
                trie.insert(&Key::new(c.len as u32, c.addr.octets()), &1, 0)
                    .map_err(|e| fail(&format!("bypass {c}"), &e))?;
            }
        }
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
                self.forget_link(prog, link_id(ifindex, hook, prio));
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
        let (id, prio) = self.attach_one(PROG_LO_INGRESS, lo_ifindex, TcAttachType::Ingress)?;
        log!("attached {PROG_LO_INGRESS} to lo ingress (prio {prio})");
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
        if let Some((lo, _)) = self.lo_link {
            if present(lo, TcAttachType::Ingress, PROG_LO_INGRESS) == Some(false) {
                log!("{PROG_LO_INGRESS} is no longer on lo ingress; re-attaching");
                // the kernel already dropped it: forget aya's link (no netlink detach)
                if let Some((_, id)) = self.lo_link.take() {
                    self.forget_link(PROG_LO_INGRESS, id);
                }
            }
        }
        // lo is wanted but not attached (just dropped, or an earlier re-attach failed): retry
        if let (Some(lo), true) = (self.want_lo, self.lo_link.is_none()) {
            changes += 1;
            // a kited lo filter we no longer track would make the attach fail with EEXIST
            if present(lo, TcAttachType::Ingress, PROG_LO_INGRESS) == Some(true)
                && tc::qdisc_detach_program(lo, TcHandle::from(TcAttachType::Ingress), PROG_LO_INGRESS).is_ok()
            {
                log!("removed an untracked {PROG_LO_INGRESS} filter from lo ingress");
            }
            match ensure_clsact(lo).and_then(|_| self.attach_lo(lo)) {
                Ok(()) => {
                    self.reattached += 1;
                    log!("re-attached {PROG_LO_INGRESS} to lo ingress (re-attach #{})", self.reattached);
                }
                Err(e) => crate::log_limited!("ERROR re-attaching lo (retried on every resync): {}", e.msg()),
            }
        }
        let gone: Vec<Attached> = self
            .links
            .values()
            .filter(|(a, _)| present(a.ifindex, TcAttachType::Egress, a.kind.prog()) == Some(false))
            .map(|(a, _)| a.clone())
            .collect();
        for a in gone {
            changes += 1;
            log!("{} is no longer on {} egress; re-attaching", a.kind.prog(), a.ifname);
            // the kernel already dropped it: forget aya's link (no netlink detach)
            if let Some((_, id)) = self.links.remove(&a.ifname) {
                self.forget_link(a.kind.prog(), id);
            }
            match self.attach_uplink(&a.ifname, a.ifindex, a.kind) {
                Ok(()) => {
                    self.reattached += 1;
                    log!(
                        "re-attached {} to {} egress (ifindex {}, re-attach #{})",
                        a.kind.prog(),
                        a.ifname,
                        a.ifindex,
                        self.reattached
                    );
                }
                // left out of `links`: the caller's want/have diff retries it and reports it
                Err(e) => crate::log_limited!("re-attaching {}: {}", a.ifname, e.msg()),
            }
        }
        changes
    }

    /// Forget attachments whose interface is gone, was re-created under the same name (new
    /// ifindex: the kernel dropped our filter with the old device) or changed link type, so the
    /// caller attaches the interface as it is now. Returns how many were dropped.
    pub fn forget_stale(&mut self, links: &[Link]) -> usize {
        let stale: Vec<(Attached, String)> = self
            .links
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
                self.detach_uplink(&a.ifname); // same ifindex, other type: really detach it
            } else if let Some((_, id)) = self.links.remove(&a.ifname) {
                // device gone: the kernel already dropped the filter; forget aya's link without a
                // netlink detach (the old ifindex may already belong to another device)
                self.forget_link(a.kind.prog(), id);
            }
        }
        stale.len()
    }

    pub fn attach_uplink(&mut self, ifname: &str, ifindex: u32, kind: Kind) -> Result<(), Fail> {
        if self.links.contains_key(ifname) {
            return Ok(());
        }
        ensure_clsact(ifindex)?; // never deleted (lo included): others may share it (see README)
                                 // a kited filter we no longer track (a failed detach, a crashed run, the other program
                                 // after a link type change) would make the attach fail with EEXIST: remove it first
        for prog in [PROG_EGRESS_ETH, PROG_EGRESS_RAWIP] {
            if present(ifindex, TcAttachType::Egress, prog) == Some(true)
                && tc::qdisc_detach_program(ifindex, TcHandle::from(TcAttachType::Egress), prog).is_ok()
            {
                log!("removed a leftover {prog} filter from {ifname} egress");
            }
        }
        let (id, prio) = self.attach_one(kind.prog(), ifindex, TcAttachType::Egress)?;
        log!("attached {} to {ifname} egress (ifindex {ifindex}, prio {prio})", kind.prog());
        self.links.insert(ifname.to_string(), (Attached { ifname: ifname.into(), ifindex, kind, prio }, id));
        Ok(())
    }

    pub fn detach_uplink(&mut self, ifname: &str) {
        let Some((a, id)) = self.links.remove(ifname) else { return };
        let prog = a.kind.prog();
        let r = (|| -> Result<(), String> {
            let p: &mut SchedClassifier =
                self.bpf.program_mut(prog).ok_or("missing")?.try_into().map_err(|e| format!("{e}"))?;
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

    /// Detach everything this process attached (also happens implicitly on drop).
    pub fn detach_all(&mut self) {
        self.want_lo = None;
        let names: Vec<String> = self.links.keys().cloned().collect();
        for n in names {
            self.detach_uplink(&n);
        }
        if let Some((_, id)) = self.lo_link.take() {
            if let Some(p) = self.bpf.program_mut(PROG_LO_INGRESS) {
                if let Ok(p) = <&mut SchedClassifier>::try_from(p) {
                    let _ = p.detach(id);
                }
            }
            log!("detached {PROG_LO_INGRESS} from lo");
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
    use super::*;

    // The id kited uses to forget a dropped filter must be the one aya stored at attach time:
    // the same (ifindex, hook, prio, handle) gives the same id; anything else a different one.
    // Building it touches no kernel state (no CAP_BPF/CAP_NET_ADMIN needed).
    #[test]
    fn link_id_is_stable_and_distinct() {
        assert_eq!(link_id(26, TcAttachType::Egress, 1), link_id(26, TcAttachType::Egress, 1));
        assert_ne!(link_id(26, TcAttachType::Egress, 1), link_id(27, TcAttachType::Egress, 1));
        assert_ne!(link_id(1, TcAttachType::Egress, 1), link_id(1, TcAttachType::Ingress, 1));
        assert_ne!(link_id(26, TcAttachType::Egress, 1), link_id(26, TcAttachType::Egress, 2));
    }
}
