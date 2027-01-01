//! Text and JSON rendering of the runtime diagnostics.
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `protocol/ebpf/diagnostics_render.go::{WriteJSON,
//! WriteText}`. One deliberate difference, required by docs/ebpf-config.md §11 ("unknown is never
//! shown as zero"): when a counter source of the snapshot could not be read, the two counter
//! lines say `unavailable` and name the source instead of printing zeros, and the cgroup ring
//! buffer drops print `unknown` when the kernel counter was not read. Everything else is the
//! upstream text.

use crate::runtime_diagnostics::{EbpfRuntimeDiagnostics, Timestamp};
use std::fmt::Write as _;

/// Go `time.Duration.String()`.
pub fn go_duration_string(ns: i64) -> String {
    if ns == 0 {
        return "0s".into();
    }
    let sign = if ns < 0 { "-" } else { "" };
    let u = ns.unsigned_abs();
    fn with_frac(int: u64, frac: u64, digits: usize) -> String {
        if frac == 0 {
            return int.to_string();
        }
        let f = format!("{frac:0digits$}");
        format!("{int}.{}", f.trim_end_matches('0'))
    }
    if u < 1_000_000_000 {
        let (div, digits, unit) = if u < 1_000 {
            (1, 0, "ns")
        } else if u < 1_000_000 {
            (1_000, 3, "µs")
        } else {
            (1_000_000, 6, "ms")
        };
        return format!("{sign}{}{unit}", with_frac(u / div, u % div, digits));
    }
    let secs = u / 1_000_000_000;
    let frac = u % 1_000_000_000;
    let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    let s = format!("{}s", with_frac(s, frac, 9));
    if h > 0 {
        format!("{sign}{h}h{m}m{s}")
    } else if m > 0 {
        format!("{sign}{m}m{s}")
    } else {
        format!("{sign}{s}")
    }
}

/// Go `t.Format(time.RFC3339)` of a UTC timestamp: whole seconds.
pub fn rfc3339(t: &Timestamp) -> String {
    let s = t.0.as_str();
    match (s.find('.'), s.strip_suffix('Z')) {
        (Some(dot), Some(_)) => format!("{}Z", &s[..dot]),
        _ => s.to_string(),
    }
}

impl EbpfRuntimeDiagnostics {
    /// diagnostics_render.go::WriteJSON — two-space indent and a trailing newline.
    pub fn write_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }

    /// diagnostics_render.go::WriteText — a short human-readable block, one line per fact.
    pub fn write_text(&self) -> String {
        let d = self;
        let mut lines: Vec<String> = vec![format!("Tag: {}", d.tag), format!("State: {}", d.state)];
        if d.local.enabled {
            lines.push(format!("Local data plane: {}", d.local.data_plane));
        }
        if d.shared.enabled {
            lines.push(format!("Shared data plane: {}", d.shared.data_plane));
        }
        if !d.waiting_roles.is_empty() {
            lines.push(format!("Waiting paths: {}", d.waiting_roles.join(", ")));
        }
        if !d.waiting_interfaces.is_empty() {
            lines.push(format!("Waiting interfaces: {}", d.waiting_interfaces.join(", ")));
        }
        let tc = &d.tc;
        if !tc.backend_mode.is_empty() {
            if !tc.network_namespace.is_empty() {
                lines.push(format!("TC socket namespace: {}", tc.network_namespace));
            }
            lines.push(format!(
                "TC runtime: backend={} tcp_listener={} udp_listener={} udp_fallback={} attachment={} delivery={}#{} mark={} table={} priority={} slot={} attachments={} retired_attachments={} retired_deliveries={} health={} generation={}",
                tc.backend_mode,
                tc.listener_lookup_mode,
                tc.udp_listener_lookup_mode,
                tc.udp_listener_lookup_fallback,
                tc.attachment_mode,
                tc.delivery_interface,
                tc.delivery_interface_index,
                tc.routing_mark,
                tc.routing_table,
                tc.routing_priority,
                tc.routing_slot,
                tc.attachment_count,
                tc.retired_attachment_count,
                tc.retired_delivery_count,
                tc.health_status,
                tc.network_generation,
            ));
        }
        lines.push(format!("FakeIP ICMP reply: {}", d.fakeip_icmp_reply));
        if d.attachments.is_empty() {
            lines.push("Attachments: none".into());
        } else {
            lines.push("Attachments:".into());
            for a in &d.attachments {
                let framing = if a.framing.is_empty() { "n/a" } else { &a.framing };
                lines.push(format!(
                    "  {}: role={} mechanism={} framing={} slot={} fakeip_icmp={}",
                    a.interface_name, a.role, a.mechanism, framing, a.slot, a.icmp_echo_reply
                ));
            }
        }
        let r = &d.recovery;
        lines.push(format!("Recovery pending: {}", r.pending));
        if r.unrecoverable {
            lines.push("Recovery unrecoverable: true".into());
        }
        if let Some(at) = &r.last_recovery_at {
            lines.push(format!("Last recovery: {}", rfc3339(at)));
        }
        if !r.last_error.is_empty() {
            let at = r.last_error_at.clone().unwrap_or_default();
            lines.push(format!("Last error ({}): {}", rfc3339(&at), r.last_error));
        }
        for (name, path) in [("local", &d.local), ("shared", &d.shared)] {
            let b = &path.bypass_rule_set;
            lines.push(format!(
                "{name}.bypass_rule_set: consistent={} pending={} version={}",
                b.consistent, b.pending, b.policy_version
            ));
        }
        let e = &d.policy.epoch;
        lines.push(format!(
            "policy_epoch: local={}/{} shared={}/{} converged={}",
            e.local_confirmed, e.local_expected, e.shared_confirmed, e.shared_expected, e.converged
        ));
        let u = &d.udp;
        lines.push(format!("UDP sessions: {}", u.session_count));
        for rx in &u.receive {
            lines.push(format!(
                "UDP receive {}: gro={} batch_size={} read_buffer={} kernel_drops={} batches={} full_batches={} partial_batches={} max_batch={} messages={} datagrams={} gro_packets={} gro_segments={} truncated={}",
                rx.listener, rx.gro_enabled, rx.batch_size, rx.read_buffer, rx.kernel_drops, rx.read_batches,
                rx.full_batches, rx.partial_batches, rx.max_batch, rx.received_messages, rx.datagrams,
                rx.gro_packets, rx.gro_segments, rx.truncated,
            ));
        }
        let n = &u.nat;
        lines.push(format!(
            "UDP relay writes: calls={} batches={} packets={} busy_drops={} too_large={} reply_rejected={}",
            n.write_calls,
            n.write_batches,
            n.write_packets,
            n.send_busy_drops,
            n.send_too_large_drops,
            n.reply_rejected_drops
        ));
        lines.push(format!(
            "UDP NAT: active={} created={} capacity_evictions={} queue_depth={} queue_bytes={}/{} queue_drops={} socket_release_events={} socket_release_matched={} pending_release_capacity_rejected={} redirect_admission_failures={} udp_token_admission_failures={} udp_token_reverse_failures={} udp_peer_admission_failures={} tcp_peer_admission_failures={} udp_recovery_admission_failures={}",
            n.active_sessions, n.created_sessions, n.capacity_evictions, n.queue_depth, n.queue_bytes,
            n.queue_byte_capacity, n.queue_drops, n.socket_release_events, n.socket_release_matched,
            n.pending_release_capacity_rejected, n.redirect_admission_failures, n.udp_token_admission_failures,
            n.udp_token_reverse_failures, n.udp_peer_admission_failures, n.tcp_peer_admission_failures,
            n.udp_recovery_admission_failures,
        ));
        if d.local.data_plane == "cgroup" {
            let drops = r.cgroup_ringbuf_drops().map_or_else(|| "unknown".to_string(), |v| v.to_string());
            lines.push(format!(
                "Cgroup UDP recovery: kernel_ringbuf_drops={drops} userspace_queue_overflows={}",
                r.cgroup_queue_overflows
            ));
            if let Some(c) = &r.cgroup_reclaim {
                lines.push(format!(
                    "Cgroup UDP maintenance: backend={} reconcile_interval={} namespace_checks={} socket_dumps={} dump_cookies={} namespace_time={} dump_time={}",
                    c.backend,
                    go_duration_string(c.reconcile_interval_ns),
                    c.namespace_checks,
                    c.socket_dumps,
                    c.dump_cookies,
                    go_duration_string(c.namespace_time_ns as i64),
                    go_duration_string(c.dump_time_ns as i64),
                ));
                lines.push(format!(
                    "Cgroup UDP reclaim: scans={} scanned_entries={} candidate_duplicates={} reclaimed_sockets={} skipped_scans={} last_skip_reason={} failures={} pressure={} pressure_activations={}",
                    c.scans, c.scanned_entries, c.candidate_duplicates, c.reclaimed_sockets, c.skipped_scans,
                    c.last_skip_reason, c.failures, c.pressure, c.pressure_activations,
                ));
            }
        }
        let rs = &u.reply_sockets;
        lines.push(format!(
            "UDP reply sockets: count={} peak={} evicted={} capacity_rejected={}",
            rs.count, rs.peak, rs.evicted, rs.capacity_rejected
        ));
        match d.available_counters() {
            Some(c) => {
                lines.push(format!(
                    "Counters: assignment_lookup_failures={} tc_socket_lookup_failures={} tc_sk_assign_failures={} tc_assignment_update_failures={} tc_return_update_failures={} tc_return_conflicts={} tc_return_lookup_failures={} tc_local_fragment_passes={} tc_shared_fragment_passes={} token_reservation_failures={} rewrite_failures={} shared_ingress_fragment_passes={} shared_egress_fragment_passes={} shared_reconcile_failures={} recovery_attempts={} recovery_successes={} recovery_failures={}",
                    c.assignment_lookup_failures, c.tc_socket_lookup_failures, c.tc_sk_assign_failures,
                    c.tc_assignment_update_failures, c.tc_return_update_failures, c.tc_return_conflicts,
                    c.tc_return_lookup_failures, c.tc_local_fragment_passes, c.tc_shared_fragment_passes,
                    c.token_reservation_failures, c.rewrite_failures, c.shared_ingress_fragment_passes,
                    c.shared_egress_fragment_passes, c.shared_reconcile_failures, c.recovery_attempts,
                    c.recovery_successes, c.recovery_failures,
                ));
                lines.push(format!(
                    "fakeip_icmp counters: replies={} pass_through={} rewrite_failure_drops={}",
                    c.fakeip_icmp_replies, c.fakeip_icmp_pass_through, c.fakeip_icmp_rewrite_failure_drops
                ));
            }
            None => {
                let mut why = String::new();
                for s in d.counter_samples.iter().filter(|s| !s.available) {
                    if !why.is_empty() {
                        why.push_str(", ");
                    }
                    let _ = write!(why, "{}", s.source);
                    if !s.error.is_empty() {
                        let _ = write!(why, ": {}", s.error);
                    }
                }
                lines.push(format!("Counters: unavailable ({why})"));
                lines.push("fakeip_icmp counters: unavailable".into());
            }
        }
        let mut out = String::new();
        for line in lines {
            out.push_str(&line);
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_diagnostics::{EbpfCgroupReclaimDiagnostics, EbpfCounterSample};

    fn local_socket_assign() -> EbpfRuntimeDiagnostics {
        let mut d = EbpfRuntimeDiagnostics::default();
        d.tag = "kite-ebpf".into();
        d.state = "waiting_for_interface".into();
        d.local.enabled = true;
        d.local.data_plane = "socket_assign".into();
        d.waiting_roles = vec!["local".into()];
        d
    }

    // diagnostics_test.go::TestDiagnosticsWriteTextIncludesTheKeyFields
    #[test]
    fn diagnostics_write_text_includes_the_key_fields() {
        let mut d = local_socket_assign();
        let text = d.write_text();
        for want in [
            "Tag:",
            "State:",
            "Attachments:",
            "Recovery pending:",
            "UDP sessions:",
            "UDP NAT:",
            "UDP reply sockets:",
            "tc_socket_lookup_failures=",
            "tc_sk_assign_failures=",
            "tc_assignment_update_failures=",
            "tc_local_fragment_passes=",
            "tc_shared_fragment_passes=",
            "shared_ingress_fragment_passes=",
            "shared_egress_fragment_passes=",
        ] {
            assert!(text.contains(want), "missing {want:?}:\n{text}");
        }
        for unwanted in ["shared_ingress_passes=", "shared_egress_passes=", "Cgroup UDP recovery:"] {
            assert!(!text.contains(unwanted), "unexpected {unwanted:?}:\n{text}");
        }
        d.local.data_plane = "cgroup".into();
        d.recovery.cgroup_ringbuf_drops = 2;
        d.recovery.cgroup_ringbuf_drops_known = true;
        d.recovery.cgroup_queue_overflows = 3;
        assert!(d.write_text().contains("Cgroup UDP recovery: kernel_ringbuf_drops=2 userspace_queue_overflows=3\n"));
    }

    #[test]
    fn write_text_layout() {
        let d = local_socket_assign();
        let text = d.write_text();
        assert!(text.starts_with(
            "Tag: kite-ebpf\nState: waiting_for_interface\nLocal data plane: socket_assign\nWaiting paths: local\nFakeIP ICMP reply: false\nAttachments: none\nRecovery pending: false\nlocal.bypass_rule_set: consistent=false pending=false version=0\n"
        ));
        assert!(text.ends_with("fakeip_icmp counters: replies=0 pass_through=0 rewrite_failure_drops=0\n"));
    }

    #[test]
    fn write_text_tc_attachments_and_recovery() {
        let mut d = local_socket_assign();
        d.tc.backend_mode = "socket_assign".into();
        d.tc.network_namespace = "owned".into();
        d.tc.delivery_interface = "sbd0".into();
        d.tc.delivery_interface_index = 12;
        d.attachments = vec![crate::runtime_diagnostics::EbpfAttachmentDiagnostics {
            interface_name: "wlan0".into(),
            role: "local".into(),
            mechanism: "tcx".into(),
            slot: 1,
            ..Default::default()
        }];
        d.recovery.unrecoverable = true;
        d.recovery.last_recovery_at = Some(Timestamp::from_unix(1_767_000_000, 120_000_000));
        d.recovery.last_error = "attach failed".into();
        let text = d.write_text();
        assert!(text.contains("TC socket namespace: owned\nTC runtime: backend=socket_assign tcp_listener= udp_listener= udp_fallback= attachment= delivery=sbd0#12 mark=0"));
        assert!(text.contains("Attachments:\n  wlan0: role=local mechanism=tcx framing=n/a slot=1 fakeip_icmp=false\n"));
        assert!(text.contains("Recovery unrecoverable: true\n"));
        let recovery_line = text.lines().find(|l| l.starts_with("Last recovery: ")).unwrap();
        assert!(recovery_line.ends_with('Z') && !recovery_line.contains('.'), "{recovery_line}");
        // a nil LastErrorAt prints Go's zero time
        let error_line = text.lines().find(|l| l.starts_with("Last error (")).unwrap();
        assert_eq!(error_line, format!("Last error ({}): attach failed", Timestamp::default().0));
    }

    #[test]
    fn write_text_never_prints_unknown_as_zero() {
        let mut d = local_socket_assign();
        d.counter_samples = vec![EbpfCounterSample {
            source: "tc".into(),
            available: false,
            error: "stats map closed".into(),
            ..Default::default()
        }];
        d.local.data_plane = "cgroup".into();
        let text = d.write_text();
        assert!(
            text.contains("Counters: unavailable (tc: stats map closed)\nfakeip_icmp counters: unavailable\n"),
            "{text}"
        );
        assert!(!text.contains("tc_socket_lookup_failures=0"));
        assert!(text.contains("Cgroup UDP recovery: kernel_ringbuf_drops=unknown userspace_queue_overflows=0\n"));
    }

    #[test]
    fn write_text_cgroup_maintenance_durations() {
        let mut d = local_socket_assign();
        d.local.data_plane = "cgroup".into();
        d.recovery.cgroup_reclaim = Some(EbpfCgroupReclaimDiagnostics {
            backend: "sock_destroy".into(),
            reconcile_interval_ns: 30_000_000_000,
            namespace_time_ns: 1_500_000,
            dump_time_ns: 0,
            last_skip_reason: "busy".into(),
            ..Default::default()
        });
        let text = d.write_text();
        assert!(text.contains("Cgroup UDP maintenance: backend=sock_destroy reconcile_interval=30s namespace_checks=0 socket_dumps=0 dump_cookies=0 namespace_time=1.5ms dump_time=0s\n"), "{text}");
        assert!(text.contains("Cgroup UDP reclaim: scans=0 scanned_entries=0 candidate_duplicates=0 reclaimed_sockets=0 skipped_scans=0 last_skip_reason=busy failures=0 pressure=false pressure_activations=0\n"));
    }

    #[test]
    fn go_duration_strings() {
        for (ns, want) in [
            (0, "0s"),
            (1, "1ns"),
            (1_100, "1.1µs"),
            (2_200_000, "2.2ms"),
            (1_000_000_000, "1s"),
            (1_500_000_000, "1.5s"),
            (90_000_000_000, "1m30s"),
            (3_600_000_000_000, "1h0m0s"),
            (3_723_004_000_000, "1h2m3.004s"),
            (-5_000_000, "-5ms"),
        ] {
            assert_eq!(go_duration_string(ns), want, "{ns}");
        }
    }

    #[test]
    fn write_json_round_trips() {
        let d = local_socket_assign();
        let s = d.write_json();
        assert!(s.starts_with("{\n  \"selections\": {},\n  \"instance_id\": \"\","));
        assert!(s.ends_with("}\n"));
        let back: EbpfRuntimeDiagnostics = serde_json::from_str(&s).unwrap();
        assert_eq!(back, d);
    }
}
