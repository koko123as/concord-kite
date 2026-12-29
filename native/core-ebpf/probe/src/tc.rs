//! The system side of `concord tools ebpf cleanup-tc`: rtnetlink filter list / delete as
//! vishvananda/netlink `FilterList` / `FilterDel` do them for sing-ebpf `runtime/tc_cleanup.go`,
//! and a [`TcCleanupSystem`] over them. The instance slots are the lifecycle crate's
//! (`internal/ownership/instance_slot.go`, B1e); they plug in through [`SlotAcquirer`].

use crate::netlink::{attributes, request_messages, NlError};
use core_ebpf_config::tc_cleanup::{NetlinkError, SlotError, TcCleanupSystem, TcFilter};

const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;
const RTM_GETTFILTER: u16 = 46;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_NAME: u16 = 7;
const TCMSG_LEN: usize = 20;

fn tcmsg(ifindex: i32, handle: u32, parent: u32, info: u32) -> [u8; TCMSG_LEN] {
    let mut m = [0u8; TCMSG_LEN];
    // tcm_family AF_UNSPEC, padding
    m[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    m[8..12].copy_from_slice(&handle.to_ne_bytes());
    m[12..16].copy_from_slice(&parent.to_ne_bytes());
    m[16..20].copy_from_slice(&info.to_ne_bytes());
    m
}

fn c_string(d: &[u8]) -> String {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end]).into_owned()
}

/// One RTM_NEWTFILTER payload as the filter netlink.FilterList returns.
pub fn parse_filter(payload: &[u8]) -> Option<TcFilter> {
    if payload.len() < TCMSG_LEN {
        return None;
    }
    let u = |o: usize| u32::from_ne_bytes(payload[o..o + 4].try_into().unwrap());
    let attrs = attributes(payload, TCMSG_LEN);
    let kind = attrs.iter().find(|(t, _)| *t == TCA_KIND).map(|(_, d)| c_string(d)).unwrap_or_default();
    let bpf_name = (kind == "bpf").then(|| {
        attrs
            .iter()
            .find(|(t, _)| *t == TCA_OPTIONS)
            .and_then(|(_, nested)| {
                attributes(nested, 0).into_iter().find(|(t, _)| *t == TCA_BPF_NAME).map(|(_, d)| c_string(d))
            })
            .unwrap_or_default()
    });
    Some(TcFilter { link_index: u(4) as i32, handle: u(8), parent: u(12), info: u(16), kind, bpf_name })
}

fn to_netlink_error(e: NlError) -> NetlinkError {
    NetlinkError::new(e.errno, e.message)
}

/// netlink `FilterList(link, parent)`
pub fn filter_list(link_index: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError> {
    let fixed = tcmsg(link_index, 0, parent, 0);
    Ok(request_messages(RTM_GETTFILTER, NLM_F_REQUEST | NLM_F_DUMP, &fixed, &[])
        .map_err(to_netlink_error)?
        .iter()
        .filter(|(t, _)| *t == RTM_NEWTFILTER)
        .filter_map(|(_, p)| parse_filter(p))
        .filter(|f| f.link_index == link_index && f.parent == parent)
        .collect())
}

/// netlink `FilterDel(filter)`
pub fn filter_del(filter: &TcFilter) -> Result<(), NetlinkError> {
    let fixed = tcmsg(filter.link_index, filter.handle, filter.parent, filter.info);
    let mut kind = filter.kind.as_bytes().to_vec();
    kind.push(0);
    request_messages(RTM_DELTFILTER, NLM_F_REQUEST | NLM_F_ACK, &fixed, &[(TCA_KIND, &kind)])
        .map(drop)
        .map_err(to_netlink_error)
}

/// Takes and releases instance slots (B1e's ownership::acquire_instance_slot_at).
pub trait SlotAcquirer {
    type Slot;
    fn acquire(&mut self, name: &str, index: usize) -> Result<Self::Slot, SlotError>;
    fn release(&mut self, slot: Self::Slot) -> Result<(), String>;
}

/// [`TcCleanupSystem`] over rtnetlink and the given slots.
pub struct NetlinkTcCleanup<S> {
    pub slots: S,
}

impl<S: SlotAcquirer> TcCleanupSystem for NetlinkTcCleanup<S> {
    type Slot = S::Slot;
    fn link_index(&mut self, name: &str) -> Result<i32, NetlinkError> {
        crate::netlink::link_by_name(name).map(|(index, _)| index).map_err(to_netlink_error)
    }
    fn acquire_slot(&mut self, name: &str, index: usize) -> Result<S::Slot, SlotError> {
        self.slots.acquire(name, index)
    }
    fn release_slot(&mut self, slot: S::Slot) -> Result<(), String> {
        self.slots.release(slot)
    }
    fn filter_list(&mut self, link_index: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError> {
        filter_list(link_index, parent)
    }
    fn filter_del(&mut self, filter: &TcFilter) -> Result<(), NetlinkError> {
        filter_del(filter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::tc_cleanup::{tc_cleanup_matches, tc_slot_filter, TcFilterRole, HANDLE_MIN_INGRESS};

    fn attr(t: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(data);
        v.resize((v.len() + 3) & !3, 0);
        v
    }

    #[test]
    fn bpf_filter_payload() {
        let identity = tc_slot_filter(0, 0, TcFilterRole::Shared);
        let mut p = tcmsg(9, u32::from(identity.handle), HANDLE_MIN_INGRESS, 0x0001_0003).to_vec();
        p.extend(attr(TCA_KIND, b"bpf\0"));
        let mut opts = attr(1, &[0; 4]);
        opts.extend(attr(TCA_BPF_NAME, b"sb_tc_shared\0"));
        p.extend(attr(TCA_OPTIONS | 0x8000, &opts));
        let f = parse_filter(&p).unwrap();
        assert_eq!(f.bpf_name.as_deref(), Some("sb_tc_shared"));
        assert_eq!((f.link_index, f.parent, f.info), (9, HANDLE_MIN_INGRESS, 0x0001_0003));
        assert!(tc_cleanup_matches(0, 9, HANDLE_MIN_INGRESS, &f));

        let mut u32f = tcmsg(9, 0x800, HANDLE_MIN_INGRESS, 0).to_vec();
        u32f.extend(attr(TCA_KIND, b"u32\0"));
        let f = parse_filter(&u32f).unwrap();
        assert_eq!((f.kind.as_str(), f.bpf_name), ("u32", None));

        // the per-priority head entry of cls_bpf has no options: a bpf filter with an empty name
        let mut head = tcmsg(9, 0, HANDLE_MIN_INGRESS, 0x0001_0003).to_vec();
        head.extend(attr(TCA_KIND, b"bpf\0"));
        assert_eq!(parse_filter(&head).unwrap().bpf_name.as_deref(), Some(""));
    }
}
