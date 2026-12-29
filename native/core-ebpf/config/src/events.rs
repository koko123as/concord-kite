//! Structured log events of the eBPF listener (`eBPF {json}` lines, docs/ebpf-config.md §11).
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/logging.go::ebpfStructuredEvent`,
//! `lifecycle_start.go::{startInbound (the tc_runtime fields), logCgroupRuntime}`,
//! `diagnostics_render.go::logStartupSummaryLocked` (inbound_start),
//! `diagnostics_model.go::ebpfAttachmentLogSummary`, `uid_policy_log.go::formatUIDRanges`,
//! `interface_reconcile.go::reconcileInterfaces` (tc_local_waiting, tc_local_restored,
//! shared_attachments_changed, tc_network_restored, tc_attachments_changed) and
//! `shared_rewrite.go::sharedRewrite.{Start, sharedRewriteReady}` (shared_waiting, shared_active);
//! sing-ebpf `internal/core/diagnostics.go::AttachmentInfo.Equal`. Repeated warnings go through
//! [`crate::warning_limiter`].
//! The runtime that owns the values passes them in; building the line is pure. The `eBPF ` prefix
//! and the level (Debug for tc_runtime / cgroup_runtime, Info for inbound_start) are the caller's.

use crate::runtime_diagnostics::{EbpfAttachmentDiagnostics, EbpfRuntimeDiagnostics};
use serde::Serialize;
use std::collections::BTreeMap;

/// The fields of one event, each already encoded as JSON. Go's `json.Marshal` of a
/// `map[string]any` writes the keys sorted and a struct value in its field order, so struct values
/// are encoded from the struct (serde keeps field order), not through a `Value` map.
pub type EventFields = BTreeMap<String, String>;

/// Encodes one field value.
pub fn field<T: Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".into())
}

/// Go `json.Marshal` escapes these even inside strings (HTML-safe encoding).
fn go_html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// logging.go::ebpfStructuredEvent — `fields` plus `"event"`, as one JSON object.
pub fn ebpf_structured_event(event: &str, mut fields: EventFields) -> String {
    fields.insert("event".into(), field(event));
    let mut out = String::from("{");
    for (i, (key, value)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&field(key.as_str()));
        out.push(':');
        out.push_str(value);
    }
    out.push('}');
    go_html_escape(&out)
}

/// A UID range of the local policy (protocol/ebpf `uidRange`, inclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UidRange {
    pub start: u32,
    pub end: u32,
}

/// uid_policy_log.go::formatUIDRanges
pub fn format_uid_ranges(ranges: &[UidRange]) -> String {
    let parts: Vec<String> = ranges
        .iter()
        .map(|r| if r.start == r.end { r.start.to_string() } else { format!("{}-{}", r.start, r.end) })
        .collect();
    format!("[{}]", parts.join(","))
}

/// lifecycle_start.go::startInbound: "tcp", "udp" or "tcp,udp".
pub fn network_label(enable_tcp: bool, enable_udp: bool) -> &'static str {
    if enable_tcp && enable_udp {
        "tcp,udp"
    } else if enable_udp {
        "udp"
    } else {
        "tcp"
    }
}

/// The backends of the self-bypass the events copy (sing-ebpf `SelfBypassDiagnostics`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfBypassBackends {
    pub decision: String,
    pub producer: String,
    pub visibility: String,
    pub cleanup: String,
    pub attachment: String,
    pub reclaim: String,
}

impl SelfBypassBackends {
    fn insert_into(&self, fields: &mut EventFields) {
        if self.decision.is_empty() {
            return;
        }
        fields.insert("self_bypass_decision".into(), field(&self.decision));
        fields.insert("self_bypass_producer".into(), field(&self.producer));
        fields.insert("self_bypass_visibility".into(), field(&self.visibility));
        fields.insert("self_bypass_cleanup".into(), field(&self.cleanup));
        fields.insert("self_bypass_attachment".into(), field(&self.attachment));
        fields.insert("self_bypass_reclaim".into(), field(&self.reclaim));
    }
}

/// What lifecycle_start.go::logCgroupRuntime reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupRuntimeInfo {
    pub network: String,
    pub ipv6: bool,
    /// `backend.NetworkNamespaceCookie() != 0`
    pub netns_filter: bool,
    pub udp_cleanup: String,
    pub udp_time: String,
    pub udp_storage: String,
    pub userspace_udp_cleanup: String,
    pub process_tracking: String,
    pub self_bypass: SelfBypassBackends,
    /// `diagnostics.Path`
    pub cgroup: String,
    /// `i.listeners.String()`
    pub listeners: String,
    pub uid_include: Vec<UidRange>,
    pub uid_exclude: Vec<UidRange>,
}

/// lifecycle_start.go::logCgroupRuntime — the `cgroup_runtime` event (Debug).
pub fn cgroup_runtime_event(info: &CgroupRuntimeInfo) -> String {
    let mut fields: EventFields = [
        ("network", field(&info.network)),
        ("ipv6", field(&info.ipv6)),
        ("netns_filter", field(&info.netns_filter)),
        ("udp_cleanup", field(&info.udp_cleanup)),
        ("udp_time", field(&info.udp_time)),
        ("udp_storage", field(&info.udp_storage)),
        ("userspace_udp_cleanup", field(&info.userspace_udp_cleanup)),
        ("process_tracking", field(&info.process_tracking)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    info.self_bypass.insert_into(&mut fields);
    if !info.cgroup.is_empty() {
        fields.insert("cgroup".into(), field(&info.cgroup));
    }
    if !info.listeners.is_empty() {
        fields.insert("listeners".into(), field(&info.listeners));
    }
    if !info.uid_include.is_empty() {
        fields.insert("uid_include".into(), field(&format_uid_ranges(&info.uid_include)));
    }
    if !info.uid_exclude.is_empty() {
        fields.insert("uid_exclude".into(), field(&format_uid_ranges(&info.uid_exclude)));
    }
    ebpf_structured_event("cgroup_runtime", fields)
}

/// What lifecycle_start.go::startInbound puts in `tc_runtime`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcRuntimeInfo {
    /// "off" when local is disabled, else the data plane.
    pub local_data_plane: String,
    /// "off" when shared is disabled, else the data plane.
    pub shared_data_plane: String,
    pub network: String,
    pub local_ipv6: bool,
    pub shared_ipv6: bool,
    pub process_tracking: String,
    pub tc_priority: u16,
    pub self_bypass: SelfBypassBackends,
    /// Some only when shared is enabled.
    pub shared_allow_default_upstream_interface: Option<bool>,
    pub default_interface: String,
    pub local_interface: String,
    pub shared_interfaces: Vec<String>,
    pub tc_listeners: String,
    pub attachments: Vec<EbpfAttachmentDiagnostics>,
    pub shared_rewrite_listeners: String,
    /// Some when a TC socket-assign backend exists: (tcp lookup, udp lookup, udp fallback).
    pub listener_lookup: Option<(String, String, String)>,
    /// `TCNetworkInfo.Namespace != ""`
    pub owned_namespace: bool,
    pub delivery_interface: String,
    pub routing_mark: u32,
    pub routing_table: i64,
    pub routing_priority: i64,
}

/// lifecycle_start.go::startInbound — the `tc_runtime` event (Debug).
pub fn tc_runtime_event(info: &TcRuntimeInfo) -> String {
    let mut fields: EventFields = [
        ("local_data_plane", field(&info.local_data_plane)),
        ("shared_data_plane", field(&info.shared_data_plane)),
        ("network", field(&info.network)),
        ("local_ipv6", field(&info.local_ipv6)),
        ("shared_ipv6", field(&info.shared_ipv6)),
        ("process_tracking", field(&info.process_tracking)),
        ("tc_priority", field(&info.tc_priority)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    info.self_bypass.insert_into(&mut fields);
    if let Some(allow) = info.shared_allow_default_upstream_interface {
        fields.insert("shared_allow_default_upstream_interface".into(), field(&allow));
    }
    if !info.default_interface.is_empty() {
        fields.insert("default_interface".into(), field(&info.default_interface));
    }
    if !info.local_interface.is_empty() {
        fields.insert("local_interface".into(), field(&info.local_interface));
    }
    if !info.shared_interfaces.is_empty() {
        fields.insert("shared_interfaces".into(), field(&info.shared_interfaces));
    }
    if !info.tc_listeners.is_empty() {
        fields.insert("tc_listeners".into(), field(&info.tc_listeners));
    }
    if !info.attachments.is_empty() {
        fields.insert("attachments".into(), field(&info.attachments));
    }
    if !info.shared_rewrite_listeners.is_empty() {
        fields.insert("shared_rewrite_listeners".into(), field(&info.shared_rewrite_listeners));
    }
    if let Some((tcp, udp, fallback)) = &info.listener_lookup {
        fields.insert("tcp_listener_lookup".into(), field(&tcp));
        fields.insert("udp_listener_lookup".into(), field(&udp));
        if !fallback.is_empty() {
            fields.insert("udp_listener_lookup_fallback".into(), field(&fallback));
        }
    }
    if info.owned_namespace {
        fields.insert("tc_namespace".into(), field(&"owned"));
    }
    if !info.delivery_interface.is_empty() {
        fields.insert("delivery_interface".into(), field(&info.delivery_interface));
    }
    if info.routing_mark != 0 {
        fields.insert("routing_mark".into(), field(&format!("0x{:x}", info.routing_mark)));
    }
    if info.routing_table != 0 {
        fields.insert("routing_table".into(), field(&info.routing_table));
    }
    if info.routing_priority != 0 {
        fields.insert("routing_priority".into(), field(&info.routing_priority));
    }
    ebpf_structured_event("tc_runtime", fields)
}

/// diagnostics_model.go::ebpfAttachmentLogSummary
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttachmentLogSummary {
    pub interface: String,
    pub role: String,
    pub mechanism: String,
}

/// diagnostics_render.go::logStartupSummaryLocked — the `inbound_start` event (Info), built from
/// the same diagnostics the listener answers queries with.
pub fn inbound_start_event(d: &EbpfRuntimeDiagnostics) -> String {
    let mut paths = Vec::with_capacity(2);
    if d.local.enabled {
        paths.push(format!("local={}", d.local.data_plane));
    }
    if d.shared.enabled {
        paths.push(format!("shared={}", d.shared.data_plane));
    }
    let active: Vec<AttachmentLogSummary> = d
        .attachments
        .iter()
        .map(|a| AttachmentLogSummary {
            interface: a.interface_name.clone(),
            role: a.role.clone(),
            mechanism: a.mechanism.clone(),
        })
        .collect();
    let fakeip_icmp = if d.fakeip_icmp_reply {
        let covered: Vec<String> = d
            .attachments
            .iter()
            .filter(|a| a.icmp_echo_reply)
            .map(|a| format!("{}({})", a.interface_name, a.role))
            .collect();
        if covered.is_empty() {
            "enabled, not yet covering any attachment".to_string()
        } else {
            covered.join(", ")
        }
    } else {
        "off".to_string()
    };
    let fields: EventFields = [
        ("state", field(&d.state)),
        ("configured_paths", field(&paths)),
        ("active_attachments", field(&active)),
        ("waiting_paths", field(&d.waiting_roles)),
        ("waiting_interfaces", field(&d.waiting_interfaces)),
        ("fakeip_icmp", field(&fakeip_icmp)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    ebpf_structured_event("inbound_start", fields)
}

/// The level an event is logged at (the `eBPF ` prefix and the logger are the caller's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLevel {
    Debug,
    Info,
    Warn,
}

fn fields_of<const N: usize>(pairs: [(&str, String); N]) -> EventFields {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// sing-ebpf `AttachmentInfo.Equal`: the installed attachment identity; the selection history is
/// not compared, since it can change without a kernel attachment changing.
pub fn attachment_equal(a: &EbpfAttachmentDiagnostics, b: &EbpfAttachmentDiagnostics) -> bool {
    a.interface_name == b.interface_name
        && a.interface_index == b.interface_index
        && a.role == b.role
        && a.framing == b.framing
        && a.mechanism == b.mechanism
        && a.icmp_echo_reply == b.icmp_echo_reply
        && a.slot == b.slot
}

/// `slices.EqualFunc(previous, current, AttachmentInfo.Equal)`; a nil and an empty list are equal.
pub fn attachments_equal(
    previous: Option<&[EbpfAttachmentDiagnostics]>,
    current: Option<&[EbpfAttachmentDiagnostics]>,
) -> bool {
    let (p, c) = (previous.unwrap_or(&[]), current.unwrap_or(&[]));
    p.len() == c.len() && p.iter().zip(c).all(|(a, b)| attachment_equal(a, b))
}

/// interface_reconcile.go::reconcileInterfaces — the `tc_local_waiting` event (Warn): the local
/// socket-assign path has no default interface; the current attachments are kept.
pub fn tc_local_waiting_event() -> String {
    ebpf_structured_event(
        "tc_local_waiting",
        fields_of([("state", field("waiting_for_interface")), ("reason", field("default_interface_unavailable"))]),
    )
}

/// interface_reconcile.go::reconcileInterfaces — the `tc_local_restored` event (Info).
pub fn tc_local_restored_event(default_interface: &str) -> String {
    ebpf_structured_event(
        "tc_local_restored",
        fields_of([("default_interface", field(default_interface)), ("state", field("available"))]),
    )
}

/// The message reconcileInterfaces records on the default-interface limiter while it waits.
pub const TC_LOCAL_WAITING_MESSAGE: &str =
    "eBPF TC local path waiting for default interface; retaining current attachment state";

/// interface_reconcile.go::reconcileInterfaces, the default-interface branch: records the waiting
/// message on `limiter` (for diagnostics, not logged) and returns the event to log, only on a
/// transition — one `tc_local_waiting` when the interface goes away, one `tc_local_restored` when
/// it comes back. With socket assign off the tracker moves to `not_configured` silently.
pub fn default_interface_transition(
    tracker: &crate::warning_limiter::StateTracker,
    limiter: &crate::warning_limiter::WarningLimiter,
    now: std::time::Instant,
    local_socket_assign_enabled: bool,
    local_interface: &str,
) -> Option<(EventLevel, String)> {
    if local_socket_assign_enabled && local_interface.is_empty() {
        limiter.record(now, TC_LOCAL_WAITING_MESSAGE);
        let (_, changed) = tracker.transition("unavailable");
        changed.then(|| (EventLevel::Warn, tc_local_waiting_event()))
    } else if local_socket_assign_enabled {
        let (previous, changed) = tracker.transition("available");
        (changed && previous == "unavailable").then(|| (EventLevel::Info, tc_local_restored_event(local_interface)))
    } else {
        tracker.transition("not_configured");
        None
    }
}

/// interface_reconcile.go::reconcileInterfaces — the `shared_attachments_changed` event (Debug),
/// or `None` when the attachment identities are unchanged. `None` lists encode as Go's nil `null`.
pub fn shared_attachments_changed_event(
    previous: Option<&[EbpfAttachmentDiagnostics]>,
    current: Option<&[EbpfAttachmentDiagnostics]>,
) -> Option<String> {
    if attachments_equal(previous, current) {
        return None;
    }
    Some(ebpf_structured_event(
        "shared_attachments_changed",
        fields_of([("previous", field(&previous)), ("current", field(&current))]),
    ))
}

/// interface_reconcile.go::reconcileInterfaces — the `tc_network_restored` event (Info), logged
/// when the TC infrastructure repair changed something and is healthy again.
pub fn tc_network_restored_event(network_generation: u64) -> String {
    ebpf_structured_event("tc_network_restored", fields_of([("network_generation", field(&network_generation))]))
}

/// interface_reconcile.go::reconcileInterfaces — the `tc_attachments_changed` event (Info), or
/// `None` when the attachment identities are unchanged.
pub fn tc_attachments_changed_event(
    previous: Option<&[EbpfAttachmentDiagnostics]>,
    current: Option<&[EbpfAttachmentDiagnostics]>,
    network_generation: u64,
) -> Option<String> {
    if attachments_equal(previous, current) {
        return None;
    }
    Some(ebpf_structured_event(
        "tc_attachments_changed",
        fields_of([
            ("previous", field(&previous)),
            ("current", field(&current)),
            ("network_generation", field(&network_generation)),
        ]),
    ))
}

/// shared_rewrite.go::sharedRewrite.Start — the `shared_waiting` event (Debug): started, but no
/// shared interface is up yet. `None` is Go's nil `s.interfaces` (`null`).
pub fn shared_waiting_event(interfaces: Option<&[String]>) -> String {
    ebpf_structured_event("shared_waiting", fields_of([("interfaces", field(&interfaces))]))
}

/// What shared_rewrite.go::sharedRewrite.sharedRewriteReady puts in `shared_active`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedActiveInfo {
    /// `nil` encodes as `null`.
    pub attachments: Option<Vec<String>>,
    pub allow_default_upstream_interface: bool,
    pub listener_port: u16,
    pub dns_mode: String,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    pub source_cidr_include: usize,
    pub source_cidr_exclude: usize,
    pub source_mac_include: usize,
    pub source_mac_exclude: usize,
}

/// shared_rewrite.go::sharedRewrite.sharedRewriteReady — the `shared_active` event (Debug).
pub fn shared_active_event(info: &SharedActiveInfo) -> String {
    ebpf_structured_event(
        "shared_active",
        fields_of([
            ("attachments", field(&info.attachments)),
            ("allow_default_upstream_interface", field(&info.allow_default_upstream_interface)),
            ("listener_port", field(&info.listener_port)),
            ("dns_mode", field(&info.dns_mode)),
            ("ipv6", field(&info.ipv6)),
            ("bypass_private_address", field(&info.bypass_private_address)),
            ("source_cidr_include", field(&info.source_cidr_include)),
            ("source_cidr_exclude", field(&info.source_cidr_exclude)),
            ("source_mac_include", field(&info.source_mac_include)),
            ("source_mac_exclude", field(&info.source_mac_exclude)),
        ]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    // diagnostics_test.go::TestStructuredEBPFEventIsJSON
    #[test]
    fn structured_ebpf_event_is_json() {
        let message = ebpf_structured_event(
            "tc_runtime",
            [("network".to_string(), field(&"tcp,udp")), ("count".to_string(), field(&2))].into(),
        );
        let decoded: Value = serde_json::from_str(&message).unwrap();
        assert_eq!(decoded["event"], "tc_runtime");
        assert_eq!(decoded["network"], "tcp,udp");
        // Go's map encoding: sorted keys, HTML-safe escaping
        assert_eq!(message, r#"{"count":2,"event":"tc_runtime","network":"tcp,udp"}"#);
        let escaped = ebpf_structured_event("x", [("a".to_string(), field(&"<&>"))].into());
        assert_eq!(escaped, r#"{"a":"\u003c\u0026\u003e","event":"x"}"#);
    }

    #[test]
    fn format_uid_ranges_as_upstream() {
        assert_eq!(format_uid_ranges(&[]), "[]");
        assert_eq!(
            format_uid_ranges(&[UidRange { start: 0, end: 0 }, UidRange { start: 10000, end: 19999 }]),
            "[0,10000-19999]"
        );
        assert_eq!(network_label(true, true), "tcp,udp");
        assert_eq!(network_label(false, true), "udp");
        assert_eq!(network_label(true, false), "tcp");
    }

    #[test]
    fn cgroup_runtime_fields() {
        let mut info = CgroupRuntimeInfo {
            network: "tcp,udp".into(),
            ipv6: true,
            netns_filter: true,
            udp_cleanup: "sock_release".into(),
            udp_time: "coarse".into(),
            udp_storage: "sk_storage".into(),
            userspace_udp_cleanup: "off".into(),
            process_tracking: "off".into(),
            ..Default::default()
        };
        assert_eq!(
            cgroup_runtime_event(&info),
            r#"{"event":"cgroup_runtime","ipv6":true,"netns_filter":true,"network":"tcp,udp","process_tracking":"off","udp_cleanup":"sock_release","udp_storage":"sk_storage","udp_time":"coarse","userspace_udp_cleanup":"off"}"#
        );
        info.cgroup = "/sys/fs/cgroup".into();
        info.listeners = "tcp=127.0.0.1:7895".into();
        info.uid_include = vec![UidRange { start: 10123, end: 10123 }];
        info.self_bypass = SelfBypassBackends { decision: "mark".into(), ..Default::default() };
        let v: Value = serde_json::from_str(&cgroup_runtime_event(&info)).unwrap();
        assert_eq!(v["cgroup"], "/sys/fs/cgroup");
        assert_eq!(v["listeners"], "tcp=127.0.0.1:7895");
        assert_eq!(v["uid_include"], "[10123]");
        assert!(v.get("uid_exclude").is_none());
        assert_eq!(v["self_bypass_decision"], "mark");
        assert_eq!(v["self_bypass_reclaim"], "");
    }

    #[test]
    fn tc_runtime_fields() {
        let mut info = TcRuntimeInfo {
            local_data_plane: "socket_assign".into(),
            shared_data_plane: "off".into(),
            network: "tcp,udp".into(),
            local_ipv6: true,
            process_tracking: "off".into(),
            tc_priority: 1,
            ..Default::default()
        };
        let v: Value = serde_json::from_str(&tc_runtime_event(&info)).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 8);
        assert_eq!(v["event"], "tc_runtime");
        assert_eq!(v["shared_data_plane"], "off");
        assert_eq!(v["tc_priority"], 1);
        assert!(v.get("self_bypass_decision").is_none());

        info.shared_allow_default_upstream_interface = Some(false);
        info.shared_interfaces = vec!["wlan2".into()];
        info.listener_lookup = Some(("sk_lookup".into(), "sockmap".into(), String::new()));
        info.owned_namespace = true;
        info.routing_mark = 0x2000000;
        info.routing_table = 2022;
        info.attachments = vec![EbpfAttachmentDiagnostics {
            interface_name: "wlan0".into(),
            role: "local".into(),
            framing: "ethernet".into(),
            mechanism: "tcx".into(),
            ..Default::default()
        }];
        let v: Value = serde_json::from_str(&tc_runtime_event(&info)).unwrap();
        assert_eq!(v["shared_allow_default_upstream_interface"], false);
        assert_eq!(v["shared_interfaces"], json!(["wlan2"]));
        assert_eq!(v["tcp_listener_lookup"], "sk_lookup");
        assert_eq!(v["udp_listener_lookup"], "sockmap");
        assert!(v.get("udp_listener_lookup_fallback").is_none());
        assert_eq!(v["tc_namespace"], "owned");
        assert_eq!(v["routing_mark"], "0x2000000");
        assert_eq!(v["routing_table"], 2022);
        assert!(v.get("routing_priority").is_none());
        assert!(tc_runtime_event(&info).contains(
            r#""attachments":[{"interface_name":"wlan0","role":"local","framing":"ethernet","mechanism":"tcx","icmp_echo_reply":false,"slot":0}]"#
        ));
        assert_eq!(
            v["attachments"],
            json!([{"interface_name":"wlan0","role":"local","framing":"ethernet","mechanism":"tcx","icmp_echo_reply":false,"slot":0}])
        );
    }

    fn local_socket_assign_waiting() -> EbpfRuntimeDiagnostics {
        let mut d = EbpfRuntimeDiagnostics::default();
        d.local.enabled = true;
        d.local.data_plane = "socket_assign".into();
        d.state = "waiting_for_interface".into();
        d.waiting_roles = vec!["local".into()];
        d.fakeip_icmp_reply = true;
        d
    }

    // diagnostics_test.go::TestLogStartupSummaryNamesEachRequiredFact
    #[test]
    fn log_startup_summary_names_each_required_fact() {
        let message = inbound_start_event(&local_socket_assign_waiting());
        for want in [
            r#""event":"inbound_start""#,
            r#""state":"waiting_for_interface""#,
            r#""configured_paths":["local=socket_assign"]"#,
            r#""waiting_paths":["local"]"#,
            r#""fakeip_icmp":"enabled, not yet covering any attachment""#,
            r#""active_attachments":[]"#,
            r#""waiting_interfaces":[]"#,
        ] {
            assert!(message.contains(want), "{message} missing {want}");
        }
    }

    // diagnostics_test.go::TestLogStartupSummaryReportsAnActualAttachmentAndItsFakeIPICMPCoverage
    #[test]
    fn log_startup_summary_reports_an_actual_attachment_and_its_fakeip_icmp_coverage() {
        let mut d = local_socket_assign_waiting();
        d.state = "normal".into();
        d.waiting_roles.clear();
        d.attachments = vec![EbpfAttachmentDiagnostics {
            interface_name: "eth0".into(),
            role: "local".into(),
            mechanism: "tcx".into(),
            icmp_echo_reply: true,
            ..Default::default()
        }];
        let message = inbound_start_event(&d);
        assert!(
            message.contains(r#""active_attachments":[{"interface":"eth0","role":"local","mechanism":"tcx"}]"#),
            "{message}"
        );
        assert!(message.contains(r#""fakeip_icmp":"eth0(local)""#), "{message}");
        d.fakeip_icmp_reply = false;
        assert!(inbound_start_event(&d).contains(r#""fakeip_icmp":"off""#));
        d.local.enabled = false;
        assert!(inbound_start_event(&d).contains(r#""configured_paths":[]"#));
    }
    fn attachment(name: &str, role: &str) -> EbpfAttachmentDiagnostics {
        EbpfAttachmentDiagnostics {
            interface_name: name.into(),
            interface_index: 3,
            role: role.into(),
            framing: "ethernet".into(),
            mechanism: "tcx".into(),
            slot: 0,
            ..Default::default()
        }
    }

    // interface_reconcile.go::reconcileInterfaces: one waiting warning and one recovery per outage.
    #[test]
    fn default_interface_events_fire_only_on_transitions() {
        use crate::warning_limiter::{StateTracker, WarningLimiter};
        let (tracker, limiter) = (StateTracker::default(), WarningLimiter::default());
        let now = std::time::Instant::now();
        let first = default_interface_transition(&tracker, &limiter, now, true, "").expect("waiting event");
        assert_eq!(first.0, EventLevel::Warn);
        assert_eq!(
            first.1,
            r#"{"event":"tc_local_waiting","reason":"default_interface_unavailable","state":"waiting_for_interface"}"#
        );
        assert_eq!(limiter.last().0, TC_LOCAL_WAITING_MESSAGE);
        assert!(default_interface_transition(&tracker, &limiter, now, true, "").is_none());
        let restored = default_interface_transition(&tracker, &limiter, now, true, "wlan0").expect("restored event");
        assert_eq!(restored.0, EventLevel::Info);
        assert_eq!(restored.1, r#"{"default_interface":"wlan0","event":"tc_local_restored","state":"available"}"#);
        assert!(default_interface_transition(&tracker, &limiter, now, true, "wlan0").is_none());
        // available -> not_configured -> available is not a restore from unavailable.
        assert!(default_interface_transition(&tracker, &limiter, now, false, "").is_none());
        assert!(default_interface_transition(&tracker, &limiter, now, true, "wlan0").is_none());
        // The first time the interface is seen there was no outage to recover from.
        let fresh = StateTracker::default();
        assert!(default_interface_transition(&fresh, &limiter, now, true, "rmnet0").is_none());
    }

    // AttachmentInfo.Equal ignores the selection history.
    #[test]
    fn attachment_changes_compare_identity_only() {
        let a = attachment("wlan0", "local_egress");
        let mut with_selection = a.clone();
        with_selection.selections.insert("udp".into(), Default::default());
        assert!(attachments_equal(Some(&[a.clone()]), Some(&[with_selection])));
        assert!(attachments_equal(None, Some(&[])));
        assert!(tc_attachments_changed_event(Some(&[a.clone()]), Some(&[a.clone()]), 4).is_none());
        let mut moved = a.clone();
        moved.slot = 1;
        let line = tc_attachments_changed_event(None, Some(&[moved]), 4).expect("changed");
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "tc_attachments_changed");
        assert_eq!(v["previous"], Value::Null);
        assert_eq!(v["current"][0]["interface_name"], "wlan0");
        assert_eq!(v["current"][0]["slot"], 1);
        assert_eq!(v["network_generation"], 4);
        let shared = shared_attachments_changed_event(Some(&[a.clone()]), None).expect("changed");
        let v: Value = serde_json::from_str(&shared).unwrap();
        assert_eq!(v["event"], "shared_attachments_changed");
        assert_eq!(v["current"], Value::Null);
        assert_eq!(v["previous"][0]["role"], "local_egress");
    }

    #[test]
    fn network_restored_and_shared_events() {
        assert_eq!(tc_network_restored_event(7), r#"{"event":"tc_network_restored","network_generation":7}"#);
        assert_eq!(shared_waiting_event(None), r#"{"event":"shared_waiting","interfaces":null}"#);
        assert_eq!(
            shared_waiting_event(Some(&["wlan2".to_string()])),
            r#"{"event":"shared_waiting","interfaces":["wlan2"]}"#
        );
        let info = SharedActiveInfo {
            attachments: Some(vec!["wlan2".into()]),
            listener_port: 7895,
            dns_mode: "hijack".into(),
            ipv6: true,
            bypass_private_address: true,
            source_mac_exclude: 2,
            ..Default::default()
        };
        let v: Value = serde_json::from_str(&shared_active_event(&info)).unwrap();
        assert_eq!(
            v,
            json!({
                "event": "shared_active",
                "attachments": ["wlan2"],
                "allow_default_upstream_interface": false,
                "listener_port": 7895,
                "dns_mode": "hijack",
                "ipv6": true,
                "bypass_private_address": true,
                "source_cidr_include": 0,
                "source_cidr_exclude": 0,
                "source_mac_include": 0,
                "source_mac_exclude": 2
            })
        );
    }
}
