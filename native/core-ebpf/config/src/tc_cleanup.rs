//! `concord tools ebpf cleanup-tc`: preview or remove stale classic clsact filters of the eBPF
//! listener on one interface.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c `runtime/tc_cleanup.go` (CleanupStaleTCFilters,
//! inspectTCCleanupSlot, tcCleanupIdentity, tcCleanupMatches, tcCleanupDirection) and the filter
//! identities of `runtime/tc_netlink.go` (tcFilterRole, tcLegacyFilterIdentities, tcSlotFilter,
//! tcFilterGenerations, tcSlotFilterHandleBase, tcFilterListAbsent) with the handles of
//! `runtime/tc_dataplane.go` and `runtime/shared_rewrite_dataplane.go`. Netlink and the instance
//! slots (`internal/ownership/instance_slot.go`) go through [`TcCleanupSystem`]; the decisions and
//! the report are pure and tested here.

use serde::Serialize;

/// netlink `HANDLE_MIN_INGRESS`
pub const HANDLE_MIN_INGRESS: u32 = 0xFFFF_FFF2;
/// netlink `HANDLE_MIN_EGRESS`
pub const HANDLE_MIN_EGRESS: u32 = 0xFFFF_FFF3;

/// internal/ownership/instance_slot.go::MaxInstanceSlots
pub const MAX_INSTANCE_SLOTS: usize = 16;

/// tc_netlink.go::tcFilterGenerations
pub const TC_FILTER_GENERATIONS: usize = 16;

/// tc_netlink.go::tcSlotFilterHandleBase
pub const TC_SLOT_FILTER_HANDLE_BASE: u16 = 0x7000;

/// tc_dataplane.go / shared_rewrite_dataplane.go filter handles.
pub const TC_LOCAL_FILTER_HANDLE: u16 = 0x5344;
pub const TC_SHARED_FILTER_HANDLE: u16 = 0x5345;
pub const TC_LOCAL_ICMP_REPLY_FILTER_HANDLE: u16 = 0x5347;
pub const TC_SHARED_ICMP_REPLY_FILTER_HANDLE: u16 = 0x5348;
pub const SHARED_REWRITE_INGRESS_FILTER_HANDLE: u16 = 0x5342;
pub const SHARED_REWRITE_EGRESS_FILTER_HANDLE: u16 = 0x5343;
pub const SHARED_REWRITE_ICMP_FILTER_HANDLE: u16 = 0x5349;

/// tc_netlink.go::tcFilterRole
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcFilterRole {
    Local = 0,
    Shared,
    LocalIcmp,
    SharedIcmp,
    RewriteIngress,
    RewriteEgress,
    RewriteIcmp,
}

/// tc_netlink.go::tcFilterRoleCount
pub const TC_FILTER_ROLE_COUNT: usize = 7;

impl TcFilterRole {
    pub const ALL: [TcFilterRole; TC_FILTER_ROLE_COUNT] = [
        TcFilterRole::Local,
        TcFilterRole::Shared,
        TcFilterRole::LocalIcmp,
        TcFilterRole::SharedIcmp,
        TcFilterRole::RewriteIngress,
        TcFilterRole::RewriteEgress,
        TcFilterRole::RewriteIcmp,
    ];
}

/// tc_netlink.go::tcFilterIdentity
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcFilterIdentity {
    pub parent: u32,
    pub name: String,
    pub handle: u16,
}

/// tc_netlink.go::tcLegacyFilterIdentities — slot 0, generation 0.
pub fn tc_legacy_filter_identity(role: TcFilterRole) -> TcFilterIdentity {
    let (parent, name, handle) = match role {
        TcFilterRole::Local => (HANDLE_MIN_EGRESS, "sb_tc_local", TC_LOCAL_FILTER_HANDLE),
        TcFilterRole::Shared => (HANDLE_MIN_INGRESS, "sb_tc_shared", TC_SHARED_FILTER_HANDLE),
        TcFilterRole::LocalIcmp => (HANDLE_MIN_EGRESS, "sb_icmp_local", TC_LOCAL_ICMP_REPLY_FILTER_HANDLE),
        TcFilterRole::SharedIcmp => (HANDLE_MIN_INGRESS, "sb_icmp_shared", TC_SHARED_ICMP_REPLY_FILTER_HANDLE),
        TcFilterRole::RewriteIngress => (HANDLE_MIN_INGRESS, "sb_share_in", SHARED_REWRITE_INGRESS_FILTER_HANDLE),
        TcFilterRole::RewriteEgress => (HANDLE_MIN_EGRESS, "sb_share_out", SHARED_REWRITE_EGRESS_FILTER_HANDLE),
        TcFilterRole::RewriteIcmp => (HANDLE_MIN_INGRESS, "sb_icmp_share", SHARED_REWRITE_ICMP_FILTER_HANDLE),
    };
    TcFilterIdentity { parent, name: name.to_string(), handle }
}

/// tc_netlink.go::tcSlotFilter
pub fn tc_slot_filter(slot: usize, generation: usize, role: TcFilterRole) -> TcFilterIdentity {
    let mut identity = tc_legacy_filter_identity(role);
    if slot == 0 && generation == 0 {
        return identity;
    }
    identity.name.push_str(&format!(".{slot:x}"));
    if generation != 0 {
        identity.name.push_str(&format!("g{generation:x}"));
    }
    identity.handle = TC_SLOT_FILTER_HANDLE_BASE | (slot as u16) << 8 | (generation as u16) << 4 | role as u16;
    identity
}

/// internal/ownership/instance_slot.go::InstanceSlotName
pub fn instance_slot_name(base: &str, slot: usize) -> String {
    if slot == 0 {
        base.to_string()
    } else {
        format!("{base}/{slot}")
    }
}

/// The slot name of a TC interface lock (tc_netlink.go::acquireTCInterfaceLock).
pub fn tc_interface_slot_name(interface_index: i32, slot: usize) -> String {
    instance_slot_name(&format!("@sing-ebpf-tc-{interface_index}"), slot)
}

/// tc_cleanup.go::tcCleanupIdentity
pub fn tc_cleanup_identity(slot: usize, name: &str) -> Option<TcFilterIdentity> {
    if name.is_empty() {
        return None;
    }
    for generation in 0..TC_FILTER_GENERATIONS {
        for role in TcFilterRole::ALL {
            let identity = tc_slot_filter(slot, generation, role);
            if identity.name == name {
                return Some(identity);
            }
        }
    }
    None
}

/// One classic filter as netlink `FilterList` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcFilter {
    pub link_index: i32,
    pub parent: u32,
    pub handle: u32,
    /// The raw `tcm_info` (priority << 16 | protocol) a delete addresses the filter by.
    pub info: u32,
    /// netlink `Filter.Type()` ("bpf", "u32", ...).
    pub kind: String,
    /// `Some(name)` when the filter is a `*netlink.BpfFilter` (its `Name`, possibly empty).
    pub bpf_name: Option<String>,
}

/// tc_cleanup.go::tcCleanupMatches
pub fn tc_cleanup_matches(slot: usize, link_index: i32, parent: u32, filter: &TcFilter) -> bool {
    let Some(name) = filter.bpf_name.as_deref() else {
        return false;
    };
    let Some(identity) = tc_cleanup_identity(slot, name) else {
        return false;
    };
    identity.parent == parent
        && filter.parent == parent
        && filter.link_index == link_index
        && filter.handle == u32::from(identity.handle) // netlink.MakeHandle(0, handle)
}

/// tc_cleanup.go::tcCleanupDirection
pub fn tc_cleanup_direction(parent: u32) -> String {
    match parent {
        HANDLE_MIN_INGRESS => "ingress".into(),
        HANDLE_MIN_EGRESS => "egress".into(),
        other => format!("0x{other:08x}"),
    }
}

/// A netlink error: its errno when it carries one, and its `err.Error()` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkError {
    pub errno: Option<i32>,
    pub message: String,
}

impl NetlinkError {
    pub fn new(errno: Option<i32>, message: impl Into<String>) -> Self {
        NetlinkError { errno, message: message.into() }
    }
}

const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;

/// tc_netlink.go::tcFilterListAbsent
pub fn tc_filter_list_absent(err: &NetlinkError) -> bool {
    matches!(err.errno, Some(ENOENT | ENODEV | ESRCH | EINVAL))
}

/// Why an instance slot could not be taken (ownership.AcquireInstanceSlotAt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotError {
    /// ownership.ErrInstanceSlotBusy: a live instance holds it.
    Busy,
    Other(String),
}

/// Everything CleanupStaleTCFilters reads or changes.
pub trait TcCleanupSystem {
    /// A held instance slot.
    type Slot;
    /// netlink `LinkByName(name).Attrs().Index`.
    fn link_index(&mut self, name: &str) -> Result<i32, NetlinkError>;
    /// ownership.AcquireInstanceSlotAt under `name`.
    fn acquire_slot(&mut self, name: &str, index: usize) -> Result<Self::Slot, SlotError>;
    /// `slot.Close()`
    fn release_slot(&mut self, slot: Self::Slot) -> Result<(), String>;
    /// netlink `FilterList(link, parent)`
    fn filter_list(&mut self, link_index: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError>;
    /// netlink `FilterDel(filter)`
    fn filter_del(&mut self, filter: &TcFilter) -> Result<(), NetlinkError>;
}

/// tc_cleanup.go::TCCleanupReport
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TcCleanupReport {
    pub interface: String,
    pub interface_index: i32,
    pub apply: bool,
    pub scope: String,
    pub slots: Vec<TcCleanupSlotResult>,
    pub findings: Vec<TcCleanupFilterResult>,
}

/// tc_cleanup.go::TCCleanupSlotResult
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TcCleanupSlotResult {
    pub index: usize,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// tc_cleanup.go::TCCleanupFilterResult — status is would_delete, deleted, skipped or error.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TcCleanupFilterResult {
    pub slot: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub direction: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub handle: String,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    pub kind: String,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// tc_cleanup.go::CleanupStaleTCFilters — only filters with an exact slot, generation, role,
/// parent and handle identity are candidates; `apply == false` changes nothing. Never removes a
/// qdisc or a TCX link; busy slots are skipped.
pub fn cleanup_stale_tc_filters<S: TcCleanupSystem>(
    sys: &mut S,
    interface_name: &str,
    apply: bool,
) -> Result<TcCleanupReport, String> {
    if interface_name.is_empty() {
        return Err("TC cleanup requires an interface name".into());
    }
    let index =
        sys.link_index(interface_name).map_err(|e| format!("find interface {interface_name:?}: {}", e.message))?;
    let mut report = TcCleanupReport {
        interface: interface_name.to_string(),
        interface_index: index,
        apply,
        scope: "classic clsact BPF filters only; TCX links and clsact qdisc are not modified".into(),
        slots: Vec::with_capacity(MAX_INSTANCE_SLOTS),
        findings: Vec::new(),
    };
    for slot_index in 0..MAX_INSTANCE_SLOTS {
        let slot = match sys.acquire_slot(&tc_interface_slot_name(index, slot_index), slot_index) {
            Ok(slot) => slot,
            Err(SlotError::Busy) => {
                report.slots.push(TcCleanupSlotResult {
                    index: slot_index,
                    status: "busy".into(),
                    error: String::new(),
                });
                continue;
            }
            Err(SlotError::Other(e)) => {
                report.slots.push(TcCleanupSlotResult { index: slot_index, status: "error".into(), error: e.clone() });
                report.findings.push(TcCleanupFilterResult {
                    slot: slot_index,
                    status: "error".into(),
                    reason: "acquire_slot".into(),
                    error: e,
                    ..Default::default()
                });
                continue;
            }
        };
        report.slots.push(TcCleanupSlotResult { index: slot_index, status: "inspected".into(), error: String::new() });
        inspect_tc_cleanup_slot(sys, &mut report, index, slot_index);
        if let Err(e) = sys.release_slot(slot) {
            report.findings.push(TcCleanupFilterResult {
                slot: slot_index,
                status: "error".into(),
                reason: "release_slot".into(),
                error: e,
                ..Default::default()
            });
        }
    }
    Ok(report)
}

/// tc_cleanup.go::inspectTCCleanupSlot
fn inspect_tc_cleanup_slot<S: TcCleanupSystem>(
    sys: &mut S,
    report: &mut TcCleanupReport,
    link_index: i32,
    slot: usize,
) {
    for parent in [HANDLE_MIN_INGRESS, HANDLE_MIN_EGRESS] {
        let direction = tc_cleanup_direction(parent);
        let filters = match sys.filter_list(link_index, parent) {
            Ok(filters) => filters,
            Err(e) if tc_filter_list_absent(&e) => continue,
            Err(e) => {
                report.findings.push(TcCleanupFilterResult {
                    slot,
                    direction: direction.clone(),
                    status: "error".into(),
                    reason: "list_filters".into(),
                    error: e.message,
                    ..Default::default()
                });
                continue;
            }
        };
        for filter in filters {
            let mut result = TcCleanupFilterResult {
                slot,
                direction: direction.clone(),
                handle: format!("0x{:08x}", filter.handle),
                kind: filter.kind.clone(),
                name: filter.bpf_name.clone().unwrap_or_default(),
                ..Default::default()
            };
            if !tc_cleanup_matches(slot, link_index, parent, &filter) {
                result.status = "skipped".into();
                result.reason = "not_an_exact_sing_ebpf_filter_identity".into();
                report.findings.push(result);
                continue;
            }
            if !report.apply {
                result.status = "would_delete".into();
                report.findings.push(result);
                continue;
            }
            match sys.filter_del(&filter) {
                Err(e) if !matches!(e.errno, Some(ENOENT | ESRCH)) => {
                    result.status = "error".into();
                    result.reason = "delete_filter".into();
                    result.error = e.message;
                }
                _ => result.status = "deleted".into(),
            }
            report.findings.push(result);
        }
    }
}

/// cmd_tools_ebpf.go::runEBPFCleanupTC — the error the command exits with after printing the report.
pub fn tc_cleanup_report_error(report: &TcCleanupReport) -> Option<String> {
    if let Some(slot) = report.slots.iter().find(|s| s.status == "error") {
        return Some(format!("TC cleanup could not inspect slot {}: {}", slot.index, slot.error));
    }
    report
        .findings
        .iter()
        .find(|f| f.status == "error")
        .map(|f| format!("TC cleanup encountered an error ({}): {}", f.reason, f.error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn bpf(link_index: i32, identity: &TcFilterIdentity) -> TcFilter {
        TcFilter {
            link_index,
            parent: identity.parent,
            handle: u32::from(identity.handle),
            info: 0x0001_0003,
            kind: "bpf".into(),
            bpf_name: Some(identity.name.clone()),
        }
    }

    // tc_cleanup_test.go::TestTCCleanupMatchesExactFilterIdentity
    #[test]
    fn tc_cleanup_matches_exact_filter_identity() {
        let (link_index, slot, generation) = (27, 3, 2);
        let identity = tc_slot_filter(slot, generation, TcFilterRole::RewriteIngress);
        let filter = bpf(link_index, &identity);
        assert!(tc_cleanup_matches(slot, link_index, identity.parent, &filter));
        let cases: [(&str, fn(&mut TcFilter)); 5] = [
            ("wrong handle", |f| f.handle += 1),
            ("wrong parent", |f| f.parent = HANDLE_MIN_EGRESS),
            ("wrong interface", |f| f.link_index += 1),
            ("unknown name", |f| f.bpf_name = Some("other_filter".into())),
            ("not bpf", |f| f.bpf_name = None),
        ];
        for (name, mutate) in cases {
            let mut copy = filter.clone();
            mutate(&mut copy);
            assert!(!tc_cleanup_matches(slot, link_index, identity.parent, &copy), "{name}");
        }
    }

    // tc_cleanup_test.go::TestTCCleanupIdentityCoversAllDefinedSlotGenerations
    #[test]
    fn tc_cleanup_identity_covers_all_defined_slot_generations() {
        for slot in 0..MAX_INSTANCE_SLOTS {
            for generation in 0..TC_FILTER_GENERATIONS {
                for role in TcFilterRole::ALL {
                    let identity = tc_slot_filter(slot, generation, role);
                    assert_eq!(
                        tc_cleanup_identity(slot, &identity.name),
                        Some(identity),
                        "{slot} {generation} {role:?}"
                    );
                }
            }
        }
        assert_eq!(tc_cleanup_identity(0, "sbi7"), None);
        assert_eq!(tc_cleanup_identity(0, ""), None);
    }

    #[test]
    fn tc_slot_filter_names_and_handles() {
        assert_eq!(
            tc_slot_filter(0, 0, TcFilterRole::Local),
            TcFilterIdentity { parent: HANDLE_MIN_EGRESS, name: "sb_tc_local".into(), handle: 0x5344 }
        );
        assert_eq!(
            tc_slot_filter(3, 2, TcFilterRole::RewriteIngress),
            TcFilterIdentity { parent: HANDLE_MIN_INGRESS, name: "sb_share_in.3g2".into(), handle: 0x7324 }
        );
        assert_eq!(tc_slot_filter(0, 15, TcFilterRole::RewriteIcmp).name, "sb_icmp_share.0gf");
        assert_eq!(tc_slot_filter(11, 0, TcFilterRole::Shared).name, "sb_tc_shared.b");
        assert_eq!(tc_interface_slot_name(4, 0), "@sing-ebpf-tc-4");
        assert_eq!(tc_interface_slot_name(4, 5), "@sing-ebpf-tc-4/5");
        assert_eq!(tc_cleanup_direction(0x10), "0x00000010");
    }

    #[derive(Default)]
    struct Fake {
        index: i32,
        busy: BTreeSet<usize>,
        slot_errors: BTreeMap<usize, String>,
        release_errors: BTreeSet<usize>,
        filters: BTreeMap<u32, Result<Vec<TcFilter>, NetlinkError>>,
        del_errors: BTreeMap<String, NetlinkError>,
        deleted: Vec<String>,
        held: Vec<String>,
    }

    impl TcCleanupSystem for Fake {
        type Slot = usize;
        fn link_index(&mut self, name: &str) -> Result<i32, NetlinkError> {
            if name == "missing" {
                return Err(NetlinkError::new(Some(19), "Link not found"));
            }
            Ok(self.index)
        }
        fn acquire_slot(&mut self, name: &str, index: usize) -> Result<usize, SlotError> {
            if self.busy.contains(&index) {
                return Err(SlotError::Busy);
            }
            if let Some(e) = self.slot_errors.get(&index) {
                return Err(SlotError::Other(e.clone()));
            }
            self.held.push(name.to_string());
            Ok(index)
        }
        fn release_slot(&mut self, slot: usize) -> Result<(), String> {
            if self.release_errors.contains(&slot) {
                return Err("close failed".into());
            }
            Ok(())
        }
        fn filter_list(&mut self, _: i32, parent: u32) -> Result<Vec<TcFilter>, NetlinkError> {
            self.filters.get(&parent).cloned().unwrap_or(Ok(Vec::new()))
        }
        fn filter_del(&mut self, filter: &TcFilter) -> Result<(), NetlinkError> {
            let name = filter.bpf_name.clone().unwrap_or_default();
            if let Some(e) = self.del_errors.get(&name) {
                return Err(e.clone());
            }
            self.deleted.push(name);
            Ok(())
        }
    }

    // tc_cleanup_test.go::TestTCCleanupSkipsBusyInstanceSlot (a fake instead of loopback)
    #[test]
    fn tc_cleanup_skips_busy_instance_slot() {
        let mut sys = Fake { index: 1, busy: [5].into(), ..Default::default() };
        let report = cleanup_stale_tc_filters(&mut sys, "lo", false).unwrap();
        assert!(!report.apply);
        assert_eq!(report.slots.len(), MAX_INSTANCE_SLOTS);
        assert_eq!(report.slots[5].status, "busy");
        assert_eq!(report.slots[4].status, "inspected");
        assert!(report.findings.is_empty());
        assert_eq!(sys.held.len(), MAX_INSTANCE_SLOTS - 1);
        assert_eq!(sys.held[0], "@sing-ebpf-tc-1");
        assert_eq!(sys.held[1], "@sing-ebpf-tc-1/1");
        assert_eq!(tc_cleanup_report_error(&report), None);
    }

    #[test]
    fn tc_cleanup_preview_and_apply() {
        let index = 9;
        let own = tc_slot_filter(0, 0, TcFilterRole::Shared);
        let other_slot = tc_slot_filter(2, 0, TcFilterRole::Shared);
        let foreign = TcFilter {
            link_index: index,
            parent: HANDLE_MIN_INGRESS,
            handle: 1,
            info: 0,
            kind: "u32".into(),
            bpf_name: None,
        };
        let gone = tc_slot_filter(0, 1, TcFilterRole::RewriteIngress);
        let make = || Fake {
            index,
            filters: [
                (
                    HANDLE_MIN_INGRESS,
                    Ok(vec![bpf(index, &own), bpf(index, &other_slot), foreign.clone(), bpf(index, &gone)]),
                ),
                (HANDLE_MIN_EGRESS, Err(NetlinkError::new(Some(2), "no such file or directory"))),
            ]
            .into(),
            del_errors: [(gone.name.clone(), NetlinkError::new(Some(2), "no such file or directory"))].into(),
            ..Default::default()
        };

        let mut sys = make();
        let report = cleanup_stale_tc_filters(&mut sys, "wlan2", false).unwrap();
        assert!(sys.deleted.is_empty());
        let slot0: Vec<_> = report.findings.iter().filter(|f| f.slot == 0).collect();
        assert_eq!(slot0.len(), 4);
        assert_eq!(slot0[0].status, "would_delete");
        assert_eq!(slot0[0].direction, "ingress");
        assert_eq!(slot0[0].handle, "0x00005345");
        assert_eq!(slot0[1].status, "skipped");
        assert_eq!(slot0[1].reason, "not_an_exact_sing_ebpf_filter_identity");
        assert_eq!(slot0[2].kind, "u32");
        assert_eq!(slot0[2].name, "");
        assert_eq!(slot0[3].status, "would_delete");
        // slot 2 sees its own filter as a candidate
        assert!(report.findings.iter().any(|f| f.slot == 2 && f.name == other_slot.name && f.status == "would_delete"));

        let mut sys = make();
        let report = cleanup_stale_tc_filters(&mut sys, "wlan2", true).unwrap();
        assert_eq!(sys.deleted, vec![own.name.clone(), other_slot.name.clone()]);
        // ENOENT on delete counts as deleted
        assert!(report.findings.iter().any(|f| f.name == gone.name && f.status == "deleted"));
        assert_eq!(tc_cleanup_report_error(&report), None);
    }

    #[test]
    fn tc_cleanup_errors() {
        let mut sys = Fake::default();
        assert_eq!(cleanup_stale_tc_filters(&mut sys, "", false).unwrap_err(), "TC cleanup requires an interface name");
        assert_eq!(
            cleanup_stale_tc_filters(&mut sys, "missing", false).unwrap_err(),
            "find interface \"missing\": Link not found"
        );

        let own = tc_slot_filter(0, 0, TcFilterRole::Local);
        let mut sys = Fake {
            index: 3,
            slot_errors: [(7, "permission denied".to_string())].into(),
            release_errors: [1].into(),
            filters: [
                (HANDLE_MIN_INGRESS, Err(NetlinkError::new(Some(1), "operation not permitted"))),
                (HANDLE_MIN_EGRESS, Ok(vec![bpf(3, &own)])),
            ]
            .into(),
            del_errors: [(own.name.clone(), NetlinkError::new(Some(16), "device or resource busy"))].into(),
            ..Default::default()
        };
        let report = cleanup_stale_tc_filters(&mut sys, "eth0", true).unwrap();
        assert_eq!(report.slots[7].status, "error");
        assert_eq!(report.slots[7].error, "permission denied");
        assert!(report.findings.iter().any(|f| f.slot == 7 && f.reason == "acquire_slot"));
        assert!(report.findings.iter().any(|f| f.slot == 1 && f.reason == "release_slot" && f.error == "close failed"));
        assert!(report.findings.iter().any(|f| f.slot == 0 && f.reason == "list_filters" && f.direction == "ingress"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.slot == 0 && f.reason == "delete_filter" && f.error == "device or resource busy"));
        assert_eq!(tc_cleanup_report_error(&report).unwrap(), "TC cleanup could not inspect slot 7: permission denied");

        let mut only_findings = report.clone();
        only_findings.slots.retain(|s| s.status != "error");
        assert_eq!(
            tc_cleanup_report_error(&only_findings).unwrap(),
            "TC cleanup encountered an error (list_filters): operation not permitted"
        );
    }

    #[test]
    fn tc_cleanup_report_json() {
        let report = TcCleanupReport {
            interface: "wlan2".into(),
            interface_index: 9,
            apply: false,
            scope: "s".into(),
            slots: vec![TcCleanupSlotResult { index: 0, status: "inspected".into(), error: String::new() }],
            findings: vec![TcCleanupFilterResult {
                slot: 0,
                direction: "egress".into(),
                kind: "bpf".into(),
                status: "skipped".into(),
                ..Default::default()
            }],
        };
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"interface":"wlan2","interface_index":9,"apply":false,"scope":"s","slots":[{"index":0,"status":"inspected"}],"findings":[{"slot":0,"direction":"egress","type":"bpf","status":"skipped"}]}"#
        );
    }
}
