//! The rtnetlink implementation of [`TcLinkOps`]: clsact qdisc and direct-action BPF filters.
//!
//! sing-ebpf `runtime/tc_netlink.go::{ensureTCClsact, attachTCFilter, tcFilterAttached,
//! detachTCFilter}` (vishvananda/netlink `QdiscAdd`, `FilterList`, `FilterAdd`, `FilterDel`). The
//! messages are built and parsed by pure functions tested here; sending goes through
//! `core-ebpf-probe::netlink::request_messages`. Everything runs in the core process (no `tc`
//! binary, no iptables): the hard rule of the module.

use core_ebpf_probe::netlink::{attributes, link_by_name, qdisc_kinds, request_messages, NlError};

use crate::attach::{FilterSpec, TcLinkOps};
use crate::dataplane_reconcile::{LinkInfo, TcFilterQuery};
use crate::TcError;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWQDISC: u16 = 36;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;
const RTM_GETTFILTER: u16 = 46;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;
const TCA_BPF_FLAGS: u16 = 8;
const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1;
const NLA_F_NESTED: u16 = 0x8000;
const TCMSG_LEN: usize = 20;
/// `TC_H_CLSACT` (== `TC_H_INGRESS`)
pub const TC_H_CLSACT: u32 = 0xFFFF_FFF1;
const ETH_P_ALL: u16 = 0x0003;

/// `struct tcmsg`: family, pad, ifindex, handle, parent, info.
pub fn tcmsg(ifindex: i32, handle: u32, parent: u32, info: u32) -> [u8; TCMSG_LEN] {
    let mut m = [0u8; TCMSG_LEN];
    m[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    m[8..12].copy_from_slice(&handle.to_ne_bytes());
    m[12..16].copy_from_slice(&parent.to_ne_bytes());
    m[16..20].copy_from_slice(&info.to_ne_bytes());
    m
}

/// netlink `FilterAttrs` `info`: priority in the high half, the protocol in network order below.
pub fn filter_info(priority: u16) -> u32 {
    (u32::from(priority) << 16) | u32::from(ETH_P_ALL.to_be())
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// One nested attribute block (`TCA_OPTIONS` body).
pub fn encode_attrs(attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, data) in attrs {
        out.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&t.to_ne_bytes());
        out.extend_from_slice(data);
        out.resize((out.len() + 3) & !3, 0);
    }
    out
}

/// `TCA_OPTIONS` of a direct-action BPF filter.
pub fn bpf_filter_options(program_fd: i32, name: &str) -> Vec<u8> {
    encode_attrs(&[
        (TCA_BPF_FD, &(program_fd as u32).to_ne_bytes()),
        (TCA_BPF_NAME, &cstr(name)),
        (TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes()),
    ])
}

/// One filter of a `RTM_GETTFILTER` dump, the attributes `attachTCFilter` and `tcFilterAttached`
/// compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFilter {
    pub ifindex: i32,
    pub parent: u32,
    pub handle: u32,
    pub priority: u16,
    pub kind: String,
    /// `TCA_BPF_NAME` (BPF filters only)
    pub name: Option<String>,
    pub direct_action: bool,
}

fn attr_str(d: &[u8]) -> String {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end]).into_owned()
}

/// Parses one RTM_NEWTFILTER payload.
pub fn parse_filter(payload: &[u8]) -> Option<ListedFilter> {
    if payload.len() < TCMSG_LEN {
        return None;
    }
    let u32_at = |o: usize| u32::from_ne_bytes(payload[o..o + 4].try_into().unwrap());
    let info = u32_at(16);
    let mut f = ListedFilter {
        ifindex: u32_at(4) as i32,
        handle: u32_at(8),
        parent: u32_at(12),
        priority: (info >> 16) as u16,
        kind: String::new(),
        name: None,
        direct_action: false,
    };
    for (t, d) in attributes(payload, TCMSG_LEN) {
        match t {
            TCA_KIND => f.kind = attr_str(d),
            TCA_OPTIONS => {
                for (ot, od) in attributes(d, 0) {
                    match ot {
                        TCA_BPF_NAME => f.name = Some(attr_str(od)),
                        TCA_BPF_FLAGS if od.len() >= 4 => {
                            f.direct_action =
                                u32::from_ne_bytes(od[..4].try_into().unwrap()) & TCA_BPF_FLAG_ACT_DIRECT != 0
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some(f)
}

/// What attachTCFilter does with the filters already on the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachPlan {
    /// Delete these (same program name: an earlier incarnation of ours), then add.
    Replace(Vec<ListedFilter>),
    /// Another filter owns the handle.
    HandleConflict,
}

/// attachTCFilter's scan of `FilterList(link, parent)`.
pub fn plan_attach(existing: &[ListedFilter], spec: &FilterSpec) -> AttachPlan {
    let mut stale = Vec::new();
    for f in existing {
        if f.kind == "bpf" && f.name.as_deref() == Some(spec.name.as_str()) {
            stale.push(f.clone());
            continue;
        }
        if f.handle == u32::from(spec.handle) {
            return AttachPlan::HandleConflict;
        }
    }
    AttachPlan::Replace(stale)
}

/// tcFilterAttached's match.
pub fn filter_matches(f: &ListedFilter, spec_name: &str, handle: u16, priority: u16) -> bool {
    f.kind == "bpf"
        && f.handle == u32::from(handle)
        && f.priority == priority
        && f.name.as_deref() == Some(spec_name)
        && f.direct_action
}

fn nl(e: NlError) -> TcError {
    TcError::kernel(e.message)
}

fn errno_is(e: &NlError, codes: &[i32]) -> bool {
    e.errno.is_some_and(|c| codes.contains(&c))
}

/// An attached filter, as detachTCFilter needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedFilter {
    pub ifindex: i32,
    pub parent: u32,
    pub handle: u16,
    pub priority: u16,
    pub name: String,
}

/// rtnetlink in the calling process's network namespace.
#[derive(Debug, Default)]
pub struct NetlinkTcOps;

impl NetlinkTcOps {
    fn list(ifindex: i32, parent: u32) -> Result<Vec<ListedFilter>, NlError> {
        let fixed = tcmsg(ifindex, 0, parent, 0);
        Ok(request_messages(RTM_GETTFILTER, NLM_F_REQUEST | NLM_F_DUMP, &fixed, &[])?
            .iter()
            .filter(|(t, _)| *t == RTM_NEWTFILTER)
            .filter_map(|(_, p)| parse_filter(p))
            .filter(|f| f.ifindex == ifindex)
            .collect())
    }

    fn delete(ifindex: i32, parent: u32, handle: u32, priority: u16) -> Result<(), NlError> {
        let fixed = tcmsg(ifindex, handle, parent, filter_info(priority));
        request_messages(RTM_DELTFILTER, NLM_F_REQUEST | NLM_F_ACK, &fixed, &[(TCA_KIND, &cstr("bpf"))]).map(|_| ())
    }
}

impl TcLinkOps for NetlinkTcOps {
    type Filter = AttachedFilter;

    fn link_index(&mut self, name: &str) -> Result<i32, TcError> {
        link_by_name(name).map(|(i, _)| i).map_err(nl)
    }

    fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), TcError> {
        if qdisc_kinds(ifindex).map_err(nl)?.iter().any(|k| k == "clsact") {
            return Ok(());
        }
        let fixed = tcmsg(ifindex, 0xFFFF_0000, TC_H_CLSACT, 0);
        match request_messages(
            RTM_NEWQDISC,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            &fixed,
            &[(TCA_KIND, &cstr("clsact"))],
        ) {
            Ok(_) => Ok(()),
            Err(e) if errno_is(&e, &[libc::EEXIST]) => Ok(()),
            Err(e) => Err(nl(e)),
        }
    }

    fn attach_filter(&mut self, ifindex: i32, spec: &FilterSpec) -> Result<AttachedFilter, TcError> {
        if spec.program_fd < 0 {
            return Err(TcError::kernel("TC eBPF program is unavailable"));
        }
        let existing = Self::list(ifindex, spec.parent).map_err(nl)?;
        match plan_attach(&existing, spec) {
            AttachPlan::HandleConflict => {
                return Err(TcError::kernel(format!("TC filter handle conflict on {ifindex}")))
            }
            AttachPlan::Replace(stale) => {
                for f in stale {
                    if let Err(e) = Self::delete(ifindex, f.parent, f.handle, f.priority) {
                        if !errno_is(&e, &[libc::ENOENT]) {
                            return Err(nl(e));
                        }
                    }
                }
            }
        }
        let fixed = tcmsg(ifindex, u32::from(spec.handle), spec.parent, filter_info(spec.priority));
        let options = bpf_filter_options(spec.program_fd, &spec.name);
        request_messages(
            RTM_NEWTFILTER,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            &fixed,
            &[(TCA_KIND, &cstr("bpf")), (TCA_OPTIONS | NLA_F_NESTED, &options)],
        )
        .map_err(nl)?;
        Ok(AttachedFilter {
            ifindex,
            parent: spec.parent,
            handle: spec.handle,
            priority: spec.priority,
            name: spec.name.clone(),
        })
    }

    fn detach_filter(&mut self, f: &AttachedFilter) -> Result<(), TcError> {
        detach_filter_errno(f).map_err(nl)
    }
}

/// tc_netlink.go:252-275 `detachTCFilter` with the netlink error as it is: its errno survives,
/// as `errors.Is` sees `netlink.FilterDel`'s `syscall.Errno` through the returned error.
pub fn detach_filter_errno(f: &AttachedFilter) -> Result<(), NlError> {
    match NetlinkTcOps::delete(f.ifindex, f.parent, u32::from(f.handle), f.priority) {
        Ok(()) => Ok(()),
        Err(e) if errno_is(&e, &[libc::ENOENT, libc::ENODEV, libc::ESRCH]) => Ok(()),
        Err(e) if errno_is(&e, &[libc::EINVAL]) => {
            // EINVAL instead of ENOENT when the clsact qdisc is already gone (netd flushes it on
            // interface refreshes): done once a fresh listing confirms the filter is absent.
            match NetlinkTcOps::list(f.ifindex, f.parent) {
                Ok(list) if list.iter().any(|l| filter_matches(l, &f.name, f.handle, f.priority)) => Err(e),
                _ => Ok(()),
            }
        }
        Err(e) => Err(e),
    }
}

impl TcFilterQuery for NetlinkTcOps {
    fn link_lookup(&mut self, name: &str) -> Result<Option<LinkInfo>, TcError> {
        match link_by_name(name) {
            Ok((index, link)) => {
                Ok(Some(LinkInfo { index, encap_type: link.encap_type, hardware_addr_len: link.hardware_addr_len }))
            }
            // tc_netlink.go:301-307 tcLinkNotFound: ENODEV / ENOENT / LinkNotFoundError (ENODEV here)
            Err(e) if errno_is(&e, &[libc::ENODEV, libc::ENOENT]) => Ok(None),
            Err(e) => Err(nl(e)),
        }
    }

    fn filter_attached(
        &mut self,
        ifindex: i32,
        parent: u32,
        name: &str,
        handle: u16,
        priority: u16,
    ) -> Result<bool, TcError> {
        match Self::list(ifindex, parent) {
            Ok(list) => Ok(filter_listed(&list, name, handle, priority)),
            Err(e) if errno_is(&e, &[libc::ENOENT, libc::ENODEV, libc::ESRCH]) => Ok(false),
            Err(e) => Err(nl(e)),
        }
    }
}

/// tc_netlink.go:236-247: a direct-action BPF filter with this handle, priority and name.
pub fn filter_listed(list: &[ListedFilter], name: &str, handle: u16, priority: u16) -> bool {
    list.iter().any(|f| filter_matches(f, name, handle, priority))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(name: Option<&str>, handle: u32) -> ListedFilter {
        ListedFilter {
            ifindex: 2,
            parent: 0xFFFF_FFF3,
            handle,
            priority: 1,
            kind: "bpf".into(),
            name: name.map(Into::into),
            direct_action: true,
        }
    }

    fn spec() -> FilterSpec {
        FilterSpec { parent: 0xFFFF_FFF3, name: "sb_tc_local".into(), handle: 0x5344, priority: 1, program_fd: 9 }
    }

    #[test]
    fn info_carries_priority_and_eth_p_all_in_network_order() {
        let info = filter_info(7);
        assert_eq!(info >> 16, 7);
        assert_eq!((info & 0xffff) as u16, u16::from_be(0x0003));
    }

    #[test]
    fn filter_round_trip_through_the_parser() {
        let fixed = tcmsg(2, 0x5344, 0xFFFF_FFF3, filter_info(1));
        let mut payload = fixed.to_vec();
        payload.extend(encode_attrs(&[
            (TCA_KIND, &cstr("bpf")),
            (TCA_OPTIONS | NLA_F_NESTED, &bpf_filter_options(9, "sb_tc_local")),
        ]));
        let f = parse_filter(&payload).unwrap();
        assert_eq!(f, listed(Some("sb_tc_local"), 0x5344));
        assert!(filter_matches(&f, "sb_tc_local", 0x5344, 1));
        assert!(!filter_matches(&f, "sb_tc_local", 0x5344, 2));
    }

    #[test]
    fn options_layout() {
        let o = bpf_filter_options(9, "ab");
        // fd attr: len 8, type 6, value 9
        assert_eq!(u16::from_ne_bytes([o[0], o[1]]), 8);
        assert_eq!(u16::from_ne_bytes([o[2], o[3]]), TCA_BPF_FD);
        assert_eq!(u32::from_ne_bytes(o[4..8].try_into().unwrap()), 9);
        // name attr: len 4+3, padded to 8
        assert_eq!(u16::from_ne_bytes([o[8], o[9]]), 7);
        assert_eq!(u16::from_ne_bytes([o[10], o[11]]), TCA_BPF_NAME);
        assert_eq!(&o[12..15], b"ab\0");
        assert_eq!(o.len(), 8 + 8 + 8);
    }

    #[test]
    fn attach_plan_replaces_our_own_name_and_refuses_foreign_handles() {
        let s = spec();
        assert_eq!(
            plan_attach(&[listed(Some("sb_tc_local"), 0x5344)], &s),
            AttachPlan::Replace(vec![listed(Some("sb_tc_local"), 0x5344)])
        );
        assert_eq!(plan_attach(&[listed(Some("other"), 0x5344)], &s), AttachPlan::HandleConflict);
        assert_eq!(plan_attach(&[listed(Some("other"), 0x1)], &s), AttachPlan::Replace(vec![]));
    }
}
