//! The TC interface lock (b.2 B2c-3, part 1): one of 16 instance slots per interface index,
//! taken before anything is attached there, and the reclaim of the clsact filters a dead holder
//! of the same slot left behind.
//!
//! sing-ebpf @57b271b `runtime/tc_netlink.go::{acquireTCInterfaceLock (24-40), tcSlotOwnsFilter /
//! legacyTemporaryTCFilterName (113-135), reclaimTCSlotFilters (140-167), tcFilterListAbsent
//! (170-173)}`; the slots are `core-ebpf-runtime-core::ownership` (instance_slot.go).
//!
//! Behaviour list (one test each, below):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | L1 | the slot name is `@sing-ebpf-tc-<index>` for slot 0, `…/<n>` after; every runtime on an index holds a slot of its own, a released slot is taken by the next, other indexes do not share them (TestTCInterfaceLockSlotsArePerIndex) | :24-30, tc_dataplane_lock_test.go:59-103 |
//! | L2 | all 16 held: `interface <n> is already managed by 16 sing-ebpf runtimes`; another acquire error is `lock TC eBPF interface <n>: <e>` | :31-36 |
//! | L3 | after taking the slot its stale filters are reclaimed; a reclaim error is `reclaim stale TC filters on interface <n>: <e>` and releases the slot | :37-40 |
//! | L4 | reclaim: a missing link is nothing to do; ingress then egress; an absent listing (ENOENT / ENODEV / ESRCH / EINVAL) is skipped; only BPF filters the slot owns (every role and generation, and for slot 0 the legacy temporary `sb[ioc]<hex>` names) are deleted; an absent delete is fine | :113-173 |
//! | L5 | production netlink: `LinkByIndex` with NLM_F_ACK / IFLA_EXT_MASK (core-ebpf-probe RN1-RN2), its one reply deserialized before the link counts as present, so a malformed reply is `LinkDeserialize`'s error rather than "present" (core-ebpf-probe RN3), `FilterList` / `FilterDel` (probe::tc); on a kernel link with no clsact the listing is absent and reclaim succeeds | :141-167, link_linux.go:1723-1756, 1760-2020, filter_linux.go |

use core_ebpf_config::tc_cleanup::{
    tc_cleanup_identity, tc_filter_list_absent, tc_interface_slot_name, NetlinkError, TcFilter,
};
use core_ebpf_runtime_core::ownership::{acquire_instance_slot, InstanceSlot, SlotError, MAX_INSTANCE_SLOTS};

use crate::dataplane_attach::InterfaceLock;
use crate::TcError;

/// netlink `HANDLE_MIN_INGRESS` / `HANDLE_MIN_EGRESS`
pub const HANDLE_MIN_INGRESS: u32 = 0xFFFF_FFF2;
pub const HANDLE_MIN_EGRESS: u32 = 0xFFFF_FFF3;

/// L4: `legacyTemporaryTCFilterName`: `sb` + one of `i o c` + 1-3 hex digits (a uint16).
pub fn legacy_temporary_tc_filter_name(name: &str) -> bool {
    let b = name.as_bytes();
    if !(4..=6).contains(&b.len()) || !name.starts_with("sb") || !matches!(b[2], b'i' | b'o' | b'c') {
        return false;
    }
    u16::from_str_radix(&name[3..], 16).is_ok() && !name[3..].starts_with('+')
}

/// L4: `tcSlotOwnsFilter`.
pub fn tc_slot_owns_filter(slot: usize, name: &str) -> bool {
    tc_cleanup_identity(slot, name).is_some() || (slot == 0 && legacy_temporary_tc_filter_name(name))
}

/// The netlink calls `reclaimTCSlotFilters` makes.
pub trait ReclaimNetlink {
    /// `LinkByIndex`: `Ok(false)` for a link that is not there (`tcLinkNotFound`).
    fn link_exists(&mut self, index: i32) -> Result<bool, NetlinkError>;
    fn filter_list(&mut self, index: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError>;
    fn filter_del(&mut self, filter: &TcFilter) -> Result<(), NetlinkError>;
}

/// L5: [`ReclaimNetlink`] over rtnetlink.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProdReclaimNetlink;

impl ReclaimNetlink for ProdReclaimNetlink {
    fn link_exists(&mut self, index: i32) -> Result<bool, NetlinkError> {
        core_ebpf_probe::tc::tc_link_exists(index)
    }
    fn filter_list(&mut self, index: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError> {
        core_ebpf_probe::tc::filter_list(index, parent)
    }
    fn filter_del(&mut self, filter: &TcFilter) -> Result<(), NetlinkError> {
        core_ebpf_probe::tc::filter_del(filter)
    }
}

fn nl(e: NetlinkError) -> TcError {
    TcError::kernel(e.message)
}

/// L4: `reclaimTCSlotFilters`.
pub fn reclaim_tc_slot_filters<N: ReclaimNetlink + ?Sized>(
    nl_: &mut N,
    index: i32,
    slot: usize,
) -> Result<(), TcError> {
    if !nl_.link_exists(index).map_err(nl)? {
        return Ok(());
    }
    for parent in [HANDLE_MIN_INGRESS, HANDLE_MIN_EGRESS] {
        let filters = match nl_.filter_list(index, parent) {
            Ok(f) => f,
            Err(e) if tc_filter_list_absent(&e) => continue,
            Err(e) => return Err(nl(e)),
        };
        for f in filters {
            let Some(name) = f.bpf_name.as_deref() else { continue };
            if !tc_slot_owns_filter(slot, name) {
                continue;
            }
            match nl_.filter_del(&f) {
                Ok(()) => {}
                Err(e) if tc_filter_list_absent(&e) => {}
                Err(e) => return Err(nl(e)),
            }
        }
    }
    Ok(())
}

/// The held interface lock (`*ownership.InstanceSlot`).
#[derive(Debug)]
pub struct TcInterfaceLock(pub InstanceSlot);

impl InterfaceLock for TcInterfaceLock {
    fn slot(&self) -> usize {
        self.0.index()
    }
    fn close(&mut self) -> Result<(), TcError> {
        self.0.close();
        Ok(())
    }
}

/// L1-L3: `acquireTCInterfaceLock` with the slot acquisition injected (`acquire`), so the slot
/// bookkeeping is the real one and the name is testable.
pub fn acquire_tc_interface_lock_with<S, N: ReclaimNetlink + ?Sized>(
    nl_: &mut N,
    interface_name: &str,
    interface_index: i32,
    acquire: impl FnOnce(&dyn Fn(usize) -> String) -> Result<S, SlotError>,
    slot_index: impl Fn(&S) -> usize,
    release: impl FnOnce(&mut S),
) -> Result<S, TcError> {
    let name = move |slot: usize| tc_interface_slot_name(interface_index, slot);
    let mut slot = match acquire(&name) {
        Ok(s) => s,
        Err(SlotError::Exhausted) => {
            return Err(TcError::kernel(format!(
                "interface {interface_name} is already managed by {MAX_INSTANCE_SLOTS} sing-ebpf runtimes"
            )))
        }
        Err(e) => return Err(TcError::kernel(e.to_string()).cause(format!("lock TC eBPF interface {interface_name}"))),
    };
    if let Err(e) = reclaim_tc_slot_filters(nl_, interface_index, slot_index(&slot)) {
        // E.Errors(cause, slot.Close()): Close cannot fail
        release(&mut slot);
        return Err(e.cause(format!("reclaim stale TC filters on interface {interface_name}")));
    }
    Ok(slot)
}

/// L1-L3: `acquireTCInterfaceLock` over the process's abstract-socket slots.
pub fn acquire_tc_interface_lock<N: ReclaimNetlink + ?Sized>(
    nl_: &mut N,
    interface_name: &str,
    interface_index: i32,
) -> Result<TcInterfaceLock, TcError> {
    acquire_tc_interface_lock_with(
        nl_,
        interface_name,
        interface_index,
        |name| acquire_instance_slot(name),
        |s: &InstanceSlot| s.index(),
        |s: &mut InstanceSlot| s.close(),
    )
    .map(TcInterfaceLock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Nl {
        gone: bool,
        list_err: Option<i32>,
        del_err: Option<i32>,
        filters: Vec<TcFilter>,
        deleted: Vec<String>,
        listed: Vec<u32>,
    }

    impl ReclaimNetlink for Nl {
        fn link_exists(&mut self, _: i32) -> Result<bool, NetlinkError> {
            Ok(!self.gone)
        }
        fn filter_list(&mut self, _: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError> {
            self.listed.push(parent);
            if let Some(e) = self.list_err {
                return Err(NetlinkError::new(Some(e), format!("errno {e}")));
            }
            Ok(self.filters.iter().filter(|f| f.parent == parent).cloned().collect())
        }
        fn filter_del(&mut self, f: &TcFilter) -> Result<(), NetlinkError> {
            if let Some(e) = self.del_err {
                return Err(NetlinkError::new(Some(e), format!("errno {e}")));
            }
            self.deleted.push(f.bpf_name.clone().unwrap_or_default());
            Ok(())
        }
    }

    fn filter(parent: u32, name: Option<&str>) -> TcFilter {
        TcFilter {
            link_index: 7,
            parent,
            handle: 1,
            info: 0,
            kind: if name.is_some() { "bpf" } else { "u32" }.into(),
            bpf_name: name.map(Into::into),
        }
    }

    /// Index well away from what a running inbound would use (tc_dataplane_lock_test.go:20).
    const IDX: i32 = 0x7f00 + 0x100;

    fn held(index: i32) -> bool {
        // tcLockHeld: slot 0 of the index is held when it cannot be bound
        core_ebpf_runtime_core::ownership::acquire_instance_slot_at(&|s| tc_interface_slot_name(index, s), 0).is_err()
    }

    /// L5: tc_netlink.go:141-167 on the kernel (no root): a missing index is nothing to do; lo
    /// has no clsact, so both listings are absent (tcFilterListAbsent) and nothing is deleted
    #[test]
    fn l5_prod_reclaim_on_kernel() {
        let mut n = ProdReclaimNetlink;
        assert_eq!(n.link_exists(0x7fff_fff0), Ok(false));
        assert!(reclaim_tc_slot_filters(&mut n, 0x7fff_fff0, 0).is_ok());
        assert_eq!(n.link_exists(1), Ok(true));
        let listed = n.filter_list(1, HANDLE_MIN_INGRESS);
        assert!(
            listed.as_ref().map_or_else(tc_filter_list_absent, |f| f.iter().all(|f| f.bpf_name.is_none())),
            "{listed:?}"
        );
        assert!(reclaim_tc_slot_filters(&mut n, 1, 0).is_ok());
    }

    /// L1 (TestTCInterfaceLockSlotsArePerIndex, tc_dataplane_lock_test.go:59-103)
    #[test]
    fn l1_slots_are_per_index() {
        assert_eq!(tc_interface_slot_name(5, 0), "@sing-ebpf-tc-5");
        assert_eq!(tc_interface_slot_name(5, 3), "@sing-ebpf-tc-5/3");
        let mut n = Nl { gone: true, ..Default::default() };
        let mut held_slots = Vec::new();
        for want in 0..MAX_INSTANCE_SLOTS {
            let l = acquire_tc_interface_lock(&mut n, "runtime", IDX).unwrap();
            assert_eq!(l.slot(), want);
            held_slots.push(l);
        }
        assert!(held(IDX));
        let e = acquire_tc_interface_lock(&mut n, "one-too-many", IDX).unwrap_err();
        assert_eq!(e.message, "interface one-too-many is already managed by 16 sing-ebpf runtimes");
        let mut other = acquire_tc_interface_lock(&mut n, "other", IDX + 0x40).unwrap();
        assert_eq!(other.slot(), 0, "another index starts at slot 0");
        other.close().unwrap();
        held_slots[3].close().unwrap();
        let reused = acquire_tc_interface_lock(&mut n, "next", IDX).unwrap();
        assert_eq!(reused.slot(), 3, "the released slot is taken by the next runtime");
    }

    /// L2/L3 (:31-40)
    #[test]
    fn l2_l3_errors_and_release() {
        let mut n = Nl::default();
        let e = acquire_tc_interface_lock_with(
            &mut n,
            "wlan0",
            7,
            |_| Err::<usize, _>(SlotError::Io("listen unixgram @x: bind: permission denied".into())),
            |s| *s,
            |_| {},
        )
        .unwrap_err();
        assert_eq!(e.message, "lock TC eBPF interface wlan0: listen unixgram @x: bind: permission denied");
        let mut n = Nl { list_err: Some(libc::EPERM), ..Default::default() };
        let mut released = false;
        let e = acquire_tc_interface_lock_with(&mut n, "wlan0", 7, |name| Ok(name(2)), |_| 2, |_| released = true)
            .unwrap_err();
        assert_eq!(e.message, "reclaim stale TC filters on interface wlan0: errno 1");
        assert!(released, "the slot is released");
        let mut n = Nl::default();
        let got = acquire_tc_interface_lock_with(&mut n, "wlan0", 7, |name| Ok(name(2)), |_| 2, |_| {}).unwrap();
        assert_eq!(got, "@sing-ebpf-tc-7/2");
        assert_eq!(n.listed, vec![HANDLE_MIN_INGRESS, HANDLE_MIN_EGRESS], "reclaimed after taking the slot");
    }

    /// L4 (:113-173)
    #[test]
    fn l4_reclaim() {
        let own0 =
            core_ebpf_config::tc_cleanup::tc_slot_filter(0, 0, core_ebpf_config::tc_cleanup::TcFilterRole::Local);
        let own2 =
            core_ebpf_config::tc_cleanup::tc_slot_filter(2, 1, core_ebpf_config::tc_cleanup::TcFilterRole::Shared);
        let mut n = Nl {
            filters: vec![
                filter(HANDLE_MIN_EGRESS, Some(&own0.name)),
                filter(HANDLE_MIN_INGRESS, Some(&own2.name)),
                filter(HANDLE_MIN_INGRESS, Some("sbi1f")),
                filter(HANDLE_MIN_INGRESS, Some("other")),
                filter(HANDLE_MIN_INGRESS, None),
            ],
            ..Default::default()
        };
        reclaim_tc_slot_filters(&mut n, 7, 0).unwrap();
        assert_eq!(n.deleted, vec!["sbi1f".to_string(), own0.name.clone()], "ingress first; legacy names for slot 0");
        n.deleted.clear();
        reclaim_tc_slot_filters(&mut n, 7, 2).unwrap();
        assert_eq!(n.deleted, vec![own2.name.clone()], "only its own slot's names");

        assert!(legacy_temporary_tc_filter_name("sbo0"));
        assert!(legacy_temporary_tc_filter_name("sbcfff"));
        assert!(!legacy_temporary_tc_filter_name("sbcffff"), "longer than 6 (Go :125)");
        assert!(!legacy_temporary_tc_filter_name("sbi+1"), "ParseUint takes no sign");
        assert!(!legacy_temporary_tc_filter_name("sbx1"));
        assert!(!legacy_temporary_tc_filter_name("sbi"), "too short");
        assert!(!legacy_temporary_tc_filter_name("sbig"));
        assert!(!tc_slot_owns_filter(1, "sbi1f"), "legacy names only for slot 0");

        let mut n = Nl { gone: true, list_err: Some(libc::EPERM), ..Default::default() };
        reclaim_tc_slot_filters(&mut n, 7, 0).unwrap();
        assert!(n.listed.is_empty(), "a missing link is nothing to do");
        for absent in [libc::ENOENT, libc::ENODEV, libc::ESRCH, libc::EINVAL] {
            let mut n = Nl { list_err: Some(absent), ..Default::default() };
            reclaim_tc_slot_filters(&mut n, 7, 0).unwrap();
            assert_eq!(n.listed.len(), 2);
        }
        let mut n = Nl { filters: vec![filter(HANDLE_MIN_EGRESS, Some(&own0.name))], ..Default::default() };
        n.del_err = Some(libc::ENOENT);
        reclaim_tc_slot_filters(&mut n, 7, 0).unwrap();
        n.del_err = Some(libc::EBUSY);
        assert_eq!(reclaim_tc_slot_filters(&mut n, 7, 0).unwrap_err().message, "errno 16");
    }
}
