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

const RTM_GETLINK: u16 = 18;
const IFLA_EXT_MASK: u16 = 29;
const RTEXT_FILTER_VF: u32 = 1;
const IFINFOMSG_LEN: usize = 16;

/// RN1: the request of netlink `LinkByIndex(index)` (link_linux.go:1723-1733): RTM_GETLINK with
/// NLM_F_REQUEST | NLM_F_ACK, an AF_UNSPEC ifinfomsg carrying the index, and IFLA_EXT_MASK =
/// RTEXT_FILTER_VF. (flags, ifinfomsg, IFLA_EXT_MASK payload)
pub fn link_by_index_request(index: i32) -> (u16, [u8; IFINFOMSG_LEN], [u8; 4]) {
    let mut fixed = [0u8; IFINFOMSG_LEN];
    fixed[4..8].copy_from_slice(&index.to_ne_bytes());
    (NLM_F_REQUEST | NLM_F_ACK, fixed, RTEXT_FILTER_VF.to_ne_bytes())
}

/// RN2: sing-ebpf `reclaimTCSlotFilters`' link lookup (runtime/tc_netlink.go:141-147) over
/// `execGetLink` (link_linux.go:1735-1756), with `Execute`'s answer injected: `Ok(false)` when
/// `tcLinkNotFound` (tc_netlink.go:301-307) holds (ENODEV / ENOENT, or no reply =
/// LinkNotFoundError), `Ok(true)` for one reply, "More than one link found" for more, any other
/// error as it is. (推断: the reply is not deserialized; Go's LinkDeserialize error on a malformed
/// reply is not reproduced.)
pub fn tc_link_exists_with(
    get: impl FnOnce() -> Result<Vec<crate::netlink::NlMessage>, NlError>,
) -> Result<bool, NetlinkError> {
    let messages = match get() {
        Err(e) if matches!(e.errno, Some(libc::ENODEV | libc::ENOENT)) => return Ok(false),
        Err(e) => return Err(to_netlink_error(e)),
        Ok(m) => m,
    };
    match crate::default_iface::exec_get_link(messages) {
        Ok(_) => Ok(true),
        Err(e) if e.errno == Some(libc::ENODEV) => Ok(false),
        Err(e) => Err(to_netlink_error(e)),
    }
}

/// RN1-RN2 over the kernel: `LinkByIndex(index)` found the link.
pub fn tc_link_exists(index: i32) -> Result<bool, NetlinkError> {
    let (flags, fixed, mask) = link_by_index_request(index);
    tc_link_exists_with(|| crate::default_iface::execute(RTM_GETLINK, flags, &fixed, &[(IFLA_EXT_MASK, &mask)], 0))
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

    /// RN1: link_linux.go:1724-1732
    #[test]
    fn rn1_link_by_index_request() {
        let (flags, fixed, mask) = link_by_index_request(7);
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(fixed[0], 0, "AF_UNSPEC");
        assert_eq!(i32::from_ne_bytes(fixed[4..8].try_into().unwrap()), 7);
        assert_eq!(fixed[8..], [0; 8]);
        assert_eq!(u32::from_ne_bytes(mask), 1, "RTEXT_FILTER_VF");
    }

    /// RN2: tc_netlink.go:141-147, 301-307; link_linux.go:1735-1756
    #[test]
    fn rn2_tc_link_exists_classifies() {
        let err = |errno: Option<i32>| {
            move || -> Result<Vec<crate::netlink::NlMessage>, NlError> { Err(NlError { errno, message: "m".into() }) }
        };
        assert_eq!(tc_link_exists_with(err(Some(libc::ENODEV))), Ok(false));
        assert_eq!(tc_link_exists_with(err(Some(libc::ENOENT))), Ok(false));
        assert_eq!(tc_link_exists_with(err(Some(libc::EPERM))), Err(NetlinkError::new(Some(libc::EPERM), "m")));
        assert_eq!(tc_link_exists_with(|| Ok(vec![])), Ok(false), "no reply: LinkNotFoundError");
        assert_eq!(tc_link_exists_with(|| Ok(vec![(16, vec![0; 16])])), Ok(true));
        assert_eq!(
            tc_link_exists_with(|| Ok(vec![(16, vec![0; 16]), (16, vec![0; 16])])),
            Err(NetlinkError::new(None, "More than one link found"))
        );
        // the kernel: lo is index 1 in every namespace; a huge index is absent (no root needed)
        assert_eq!(tc_link_exists(1), Ok(true));
        assert_eq!(tc_link_exists(0x7fff_fff0), Ok(false));
    }
}
