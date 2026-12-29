//! Structured log events of the eBPF listener (`eBPF {json}` lines, docs/ebpf-config.md §11).
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/logging.go::ebpfStructuredEvent`,
//! `lifecycle_start.go::{startInbound (the tc_runtime fields), logCgroupRuntime}`,
//! `diagnostics_render.go::logStartupSummaryLocked` (inbound_start),
//! `diagnostics_model.go::ebpfAttachmentLogSummary` and `uid_policy_log.go::formatUIDRanges`.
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
        .map(|a| AttachmentLogSummary { interface: a.interface_name.clone(), role: a.role.clone(), mechanism: a.mechanism.clone() })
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
        assert!(message.contains(r#""active_attachments":[{"interface":"eth0","role":"local","mechanism":"tcx"}]"#), "{message}");
        assert!(message.contains(r#""fakeip_icmp":"eth0(local)""#), "{message}");
        d.fakeip_icmp_reply = false;
        assert!(inbound_start_event(&d).contains(r#""fakeip_icmp":"off""#));
        d.local.enabled = false;
        assert!(inbound_start_event(&d).contains(r#""configured_paths":[]"#));
    }
}
