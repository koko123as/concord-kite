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
/// error as it is; the one reply goes through [`link_deserialize_errors`] first, so a reply
/// `LinkDeserialize` rejects is that error (review §91).
pub fn tc_link_exists_with(
    get: impl FnOnce() -> Result<Vec<crate::netlink::NlMessage>, NlError>,
) -> Result<bool, NetlinkError> {
    let messages = match get() {
        Err(e) if matches!(e.errno, Some(libc::ENODEV | libc::ENOENT)) => return Ok(false),
        Err(e) => return Err(to_netlink_error(e)),
        Ok(m) => m,
    };
    match crate::default_iface::exec_get_link(messages) {
        Ok((_, payload)) => link_deserialize_errors(&payload).map(|()| true).map_err(to_netlink_error),
        Err(e) if e.errno == Some(libc::ENODEV) => Ok(false),
        Err(e) => Err(to_netlink_error(e)),
    }
}

const IFLA_STATS: u16 = 7;
const IFLA_LINKINFO: u16 = 18;
const IFLA_VFINFO_LIST: u16 = 22;
const IFLA_STATS64: u16 = 23;
const IFLA_XDP: u16 = 43;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_INFO_SLAVE_KIND: u16 = 4;
const IFLA_INFO_SLAVE_DATA: u16 = 5;
const IFLA_VF_INFO: u16 = 1;
/// `binary.Size` of netlink's `LinkStatistics32` / `LinkStatistics64` (link.go: 23 fields each).
const LINK_STATS32_LEN: usize = 23 * 4;
const LINK_STATS64_LEN: usize = 23 * 8;

/// RN3: the errors netlink `LinkDeserialize(nil, m)` (link_linux.go:1760-2020) returns for one
/// RTM_NEWLINK payload, everything else of the link left out: `ParseRouteAttr` of the attributes
/// after the ifinfomsg (:1763-1766, `invalid argument`); in IFLA_LINKINFO (:1794-1798) its
/// attributes, IFLA_INFO_DATA's (:1863-1867, whatever the kind) and IFLA_INFO_SLAVE_DATA's for a
/// `bond` / `vrf` slave kind (:1931-1943); IFLA_STATS / IFLA_STATS64 shorter than the statistics
/// struct (`binary.Read`: `EOF` when empty, `unexpected EOF` when short, :1967-1976); IFLA_XDP
/// (`parseLinkXdp` :2895-2899); IFLA_VFINFO_LIST and each IFLA_VF_INFO in it (:2006-2015,
/// `parseVfInfoList` :3235-3249: another type is `Incorrect element type in vf info list: <t>`).
/// IFLA_PROTINFO is parsed only with a header (`hdr != nil`), which `execGetLink` does not pass.
/// Decision (推断): where Go would panic on a malformed value (a short `Value[0:4]`, an empty kind)
/// the reply is accepted; only an ifinfomsg shorter than 16 bytes, which Go cannot slice past, is
/// an error. The kernel's replies are well-formed, so both reach the same answer on real kernels.
pub fn link_deserialize_errors(payload: &[u8]) -> Result<(), NlError> {
    use crate::default_iface::{parse_route_attr, GoBytes, Malformed};
    fn parse(b: GoBytes<'_>) -> Result<Vec<(u16, GoBytes<'_>)>, NlError> {
        parse_route_attr(b).map_err(Malformed::into_nl)
    }
    fn kind_of(v: GoBytes<'_>) -> &[u8] {
        let b = v.bytes();
        &b[..b.len().saturating_sub(1)]
    }
    if payload.len() < IFINFOMSG_LEN {
        return Err(Malformed::GoPanic("ifinfomsg").into_nl());
    }
    let rest = GoBytes::within(payload, IFINFOMSG_LEN, payload.len() - IFINFOMSG_LEN);
    for (t, value) in parse(rest)? {
        match t {
            IFLA_LINKINFO => {
                let mut slave_kind: &[u8] = &[];
                for (it, iv) in parse(value)? {
                    match it {
                        IFLA_INFO_KIND => {}
                        IFLA_INFO_DATA => {
                            parse(iv)?;
                        }
                        IFLA_INFO_SLAVE_KIND => slave_kind = kind_of(iv),
                        IFLA_INFO_SLAVE_DATA if slave_kind == b"bond" || slave_kind == b"vrf" => {
                            parse(iv)?;
                        }
                        _ => {}
                    }
                }
            }
            IFLA_STATS | IFLA_STATS64 => {
                let want = if t == IFLA_STATS { LINK_STATS32_LEN } else { LINK_STATS64_LEN };
                match value.len() {
                    0 => return Err(NlError { errno: None, message: "EOF".into() }),
                    n if n < want => return Err(NlError { errno: None, message: "unexpected EOF".into() }),
                    _ => {}
                }
            }
            IFLA_XDP => {
                parse(value)?;
            }
            IFLA_VFINFO_LIST => {
                for (vt, vv) in parse(value)? {
                    if vt != IFLA_VF_INFO {
                        return Err(NlError {
                            errno: None,
                            message: format!("Incorrect element type in vf info list: {vt}"),
                        });
                    }
                    parse(vv)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// netlink `LinkByIndex(index).Attrs().EncapType` (link_linux.go:1723-1756, `encapType` of the
/// ifinfomsg type): the RN1 request, `execGetLink` and [`link_deserialize_errors`]; a missing link
/// is ENODEV "Link not found".
pub fn link_encap_type_by_index(index: i32) -> Result<String, NlError> {
    let (flags, fixed, mask) = link_by_index_request(index);
    let messages = match crate::default_iface::execute(RTM_GETLINK, flags, &fixed, &[(IFLA_EXT_MASK, &mask)], 0) {
        Err(e) if e.errno == Some(libc::ENODEV) => {
            return Err(NlError { errno: e.errno, message: "Link not found".into() })
        }
        r => r?,
    };
    let (_, payload) = crate::default_iface::exec_get_link(messages)?;
    link_deserialize_errors(&payload)?;
    crate::netlink::parse_link(&payload)
        .map(|(_, link)| link.encap_type)
        .ok_or(NlError { errno: None, message: "malformed netlink message: ifinfomsg".into() })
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
        // the one reply is deserialized first (RN3): a malformed one is LinkDeserialize's error
        let mut bad = vec![0u8; 16];
        bad.extend_from_slice(&[2, 0, 1, 0]);
        assert_eq!(
            tc_link_exists_with(|| Ok(vec![(16, bad)])),
            Err(NetlinkError::new(Some(libc::EINVAL), "invalid argument"))
        );
        // the kernel: lo is index 1 in every namespace; a huge index is absent (no root needed)
        assert_eq!(tc_link_exists(1), Ok(true));
        assert_eq!(tc_link_exists(0x7fff_fff0), Ok(false));
    }

    /// §106: `LinkByIndex(index).Attrs().EncapType` over the kernel (link_linux.go:1723-1756,
    /// base.EncapType at :1772 from IfInfomsg.EncapType, nl/nl_linux.go:177,244 "loopback"); execGetLink's ENODEV is
    /// `LinkNotFoundError{"Link not found"}` (:1738-1741). No root needed: lo is index 1 in every
    /// namespace and a huge index is absent.
    #[test]
    fn rn_link_encap_type_by_index_over_the_kernel() {
        assert_eq!(link_encap_type_by_index(1).as_deref(), Ok("loopback"));
        let e = link_encap_type_by_index(0x7fff_fff0).unwrap_err();
        assert_eq!((e.errno, e.message.as_str()), (Some(libc::ENODEV), "Link not found"));
    }

    /// RN3: link_linux.go:1760-2020 `LinkDeserialize(nil, m)`'s errors; :3235-3249 parseVfInfoList
    #[test]
    fn rn3_link_deserialize_errors() {
        let link = |attrs: &[Vec<u8>]| {
            let mut p = vec![0u8; 16];
            for a in attrs {
                p.extend_from_slice(a);
            }
            p
        };
        let broken = [2u8, 0, 1, 0]; // an attribute of length 2: ParseRouteAttr's EINVAL
        let einval = Err(NlError { errno: Some(libc::EINVAL), message: "invalid argument".into() });
        let text = |m: &str| Err(NlError { errno: None, message: m.into() });
        assert_eq!(link_deserialize_errors(&link(&[attr(3, b"lo\0")])), Ok(()));
        assert_eq!(link_deserialize_errors(&[0u8; 15]), text("malformed netlink message: ifinfomsg"));
        assert_eq!(link_deserialize_errors(&link(&[broken.to_vec()])), einval);
        // IFLA_LINKINFO: its own attributes, IFLA_INFO_DATA whatever the kind
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_LINKINFO, &broken)])), einval);
        let info = |inner: &[Vec<u8>]| attr(IFLA_LINKINFO, &inner.concat());
        let kind = attr(IFLA_INFO_KIND, b"veth\0");
        assert_eq!(link_deserialize_errors(&link(&[info(&[kind.clone(), attr(IFLA_INFO_DATA, &broken)])])), einval);
        assert_eq!(link_deserialize_errors(&link(&[info(&[attr(IFLA_INFO_DATA, &broken)])])), einval);
        // IFLA_INFO_SLAVE_DATA only for a bond / vrf slave kind seen before it
        for (slave, want) in [(&b"bond\0"[..], einval.clone()), (b"vrf\0", einval.clone()), (b"bridge\0", Ok(()))] {
            let i = info(&[attr(IFLA_INFO_SLAVE_KIND, slave), attr(IFLA_INFO_SLAVE_DATA, &broken)]);
            assert_eq!(link_deserialize_errors(&link(&[i])), want, "{slave:?}");
        }
        assert_eq!(
            link_deserialize_errors(&link(&[info(&[
                attr(IFLA_INFO_SLAVE_DATA, &broken),
                attr(IFLA_INFO_SLAVE_KIND, b"bond\0")
            ])])),
            Ok(()),
            "the slave kind after its data"
        );
        // statistics: binary.Read of the 23-field structs
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_STATS, &[])])), text("EOF"));
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_STATS, &[0; 4])])), text("unexpected EOF"));
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_STATS, &[0; 92])])), Ok(()));
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_STATS64, &[0; 92])])), text("unexpected EOF"));
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_STATS64, &[0; 184])])), Ok(()));
        // IFLA_XDP and IFLA_VFINFO_LIST
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_XDP, &broken)])), einval);
        assert_eq!(
            link_deserialize_errors(&link(&[attr(IFLA_VFINFO_LIST, &attr(2, &[0; 4]))])),
            text("Incorrect element type in vf info list: 2")
        );
        assert_eq!(link_deserialize_errors(&link(&[attr(IFLA_VFINFO_LIST, &attr(IFLA_VF_INFO, &broken))])), einval);
        assert_eq!(
            link_deserialize_errors(&link(&[attr(IFLA_VFINFO_LIST, &attr(IFLA_VF_INFO, &attr(1, &[0; 4])))])),
            Ok(())
        );
    }
}
