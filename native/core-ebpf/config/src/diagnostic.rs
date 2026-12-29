//! eBPF preflight report parsing and readable text, for concordd (wired in by B3).
//!
//! Ported from NetProxy `src/netproxyd/internal/inbound/diagnostic.go` (ProbeReport, ParseProbeReport,
//! FormatProbeOutput, probeScope). Pure data: running `concord tools ebpf status --json` is the caller's
//! job; a preflight pass does not mean the listener is attached (startup log / records are authoritative).

use serde::Deserialize;
use std::fmt::Write as _;

/// diagnostic.go::ProbeReport — stable report of `tools ebpf status --json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ProbeReport {
    pub platform: String,
    pub kernel_release: String,
    pub architecture: String,
    pub mode: String,
    pub local_data_plane: String,
    pub shared_data_plane: String,
    pub network: Vec<String>,
    pub ipv6: bool,
    pub findings: Vec<ProbeFinding>,
    pub preflight: bool,
    pub exact_object_load: bool,
    pub summary: ProbeSummary,
    pub result: String,
}

/// diagnostic.go::ProbeFinding
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ProbeFinding {
    pub status: String,
    pub reason: String,
    pub scope: String,
    pub importance: String,
    pub feature: String,
    pub detail: String,
}

/// diagnostic.go::ProbeSummary
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ProbeSummary {
    pub pass: u64,
    pub warn: u64,
    pub fail: u64,
    pub unknown: u64,
    pub required_failures: u64,
    pub required_unknowns: u64,
    pub required_issues: u64,
}

/// diagnostic.go::ParseProbeReport
pub fn parse_probe_report(raw: &str) -> Result<ProbeReport, String> {
    if raw.trim().is_empty() {
        return Err("concord 未返回 eBPF JSON 诊断报告".into());
    }
    let r: ProbeReport = serde_json::from_str(raw).map_err(|e| format!("解析 concord eBPF JSON 诊断报告失败: {e}"))?;
    if !matches!(r.mode.as_str(), "all" | "local" | "shared") {
        return Err(format!("concord eBPF JSON 诊断报告模式无效: {:?}", r.mode));
    }
    if matches!(r.mode.as_str(), "all" | "local") && !matches!(r.local_data_plane.as_str(), "cgroup" | "socket_assign")
    {
        return Err(format!("concord eBPF JSON 诊断报告本机数据平面无效: {:?}", r.local_data_plane));
    }
    if matches!(r.mode.as_str(), "all" | "shared")
        && !matches!(r.shared_data_plane.as_str(), "packet_rewrite" | "socket_assign")
    {
        return Err(format!("concord eBPF JSON 诊断报告共享数据平面无效: {:?}", r.shared_data_plane));
    }
    if !r.preflight {
        return Err("concord 未返回 eBPF 能力预检报告".into());
    }
    if !matches!(r.result.as_str(), "preflight_passed" | "inconclusive" | "unsupported") {
        return Err(format!("concord eBPF JSON 诊断报告结论无效: {:?}", r.result));
    }
    for f in &r.findings {
        if !matches!(f.status.as_str(), "PASS" | "WARN" | "FAIL" | "UNKNOWN") {
            return Err(format!("concord eBPF 检查项状态无效: {:?}", f.status));
        }
    }
    Ok(r)
}

/// diagnostic.go::probeScope
pub fn probe_scope(scope: &str) -> &str {
    match scope {
        "common" => "基础能力",
        "local" => "本机应用流量",
        "shared" => "热点与共享网络",
        "all" => "本机应用流量、热点与共享网络",
        "tc" => "网卡接管（TC）",
        "icmp_echo_reply" => "ICMP 应答",
        other => other,
    }
}

fn plane_name(p: &str) -> &str {
    match p {
        "cgroup" => "应用套接字（cgroup，兼容）",
        "packet_rewrite" => "数据包重写",
        "socket_assign" => "套接字分配",
        _ => "",
    }
}

fn reason_text(r: &str) -> &'static str {
    match r {
        "not_permitted" => "权限不足，请检查 Root 授权和系统安全策略。",
        "unsupported" => "内核不支持所需能力，请核对内核配置或更换支持的内核。",
        "temporarily_unavailable" => "所需接口或资源暂未就绪，请就绪后重新检测。",
        "verifier_rejected" => "内核拒绝加载 eBPF 程序，请结合核心日志排查。",
        "attach_conflict" => "存在挂载或资源冲突，请检查其他接管程序。",
        _ => "",
    }
}

/// diagnostic.go::FormatProbeOutput — `probe_err` is the command error, if any.
pub fn format_probe_output(r: &ProbeReport, probe_err: Option<&str>) -> String {
    let s = &r.summary;
    let conclusion = if r.result == "unsupported" || s.required_failures > 0 {
        "当前检测范围缺少必要的 eBPF 能力"
    } else if r.result == "inconclusive" || s.required_unknowns > 0 {
        "部分必要检查无法确认，尚不能判断是否可用"
    } else if probe_err.is_some() {
        "诊断命令未正常完成，不能确认预检通过"
    } else if s.warn + s.fail + s.unknown > 0 {
        "eBPF 能力预检通过，但有注意事项"
    } else {
        "eBPF 能力预检通过"
    };
    let mut b = String::new();
    let _ = writeln!(b, "结论: {conclusion}");
    let _ = writeln!(b, "检测范围: {}", probe_scope(&r.mode));
    if !r.kernel_release.is_empty() {
        let _ = writeln!(b, "内核版本: {}", r.kernel_release);
    }
    if !r.architecture.is_empty() {
        let _ = writeln!(b, "设备架构: {}", r.architecture);
    }
    if !r.local_data_plane.is_empty() {
        let _ = writeln!(b, "本机接管方式: {}", plane_name(&r.local_data_plane));
    }
    if !r.shared_data_plane.is_empty() {
        let _ = writeln!(b, "共享网络接管方式: {}", plane_name(&r.shared_data_plane));
    }
    let _ = writeln!(b, "网络协议: {}", r.network.join("/").to_uppercase());
    let _ = writeln!(b, "IPv6: {}", if r.ipv6 { "检测" } else { "不检测" });
    let _ =
        writeln!(b, "\n检查统计: 通过 {} 项，警告 {} 项，失败 {} 项，未确认 {} 项", s.pass, s.warn, s.fail, s.unknown);
    for f in &r.findings {
        let status = match f.status.as_str() {
            "PASS" => continue,
            "WARN" => "警告",
            "FAIL" => "失败",
            "UNKNOWN" => "未确认",
            _ => "",
        };
        let importance = if f.importance == "performance" { "可选性能优化" } else { "必要能力" };
        let _ = write!(b, "\n{status} · {} · {importance}\n{}\n", probe_scope(&f.scope), f.feature);
        let reason = reason_text(&f.reason);
        if !reason.is_empty() {
            let _ = writeln!(b, "{reason}");
        }
        if !f.detail.is_empty() {
            let _ = writeln!(b, "{}", f.detail);
        }
    }
    if let Some(e) = probe_err {
        if r.result == "preflight_passed" {
            let _ = writeln!(b, "\n诊断命令错误: {e}");
        }
    }
    if r.exact_object_load {
        b.push_str("\n已检查所选 eBPF 程序能否加载，尚未验证实际挂载与网络接管。\n");
    } else {
        b.push_str("\n本次仅检查基础能力，程序加载、实际挂载与网络接管仍需启动服务验证。\n");
    }
    b.trim().to_string()
}

/// eBPF 能力检查所需的运行参数。
///
/// 移植自 NetProxy src/netproxyd/internal/inbound/diagnostic.go::ProbeOptions。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbeOptions {
    pub requested_mode: String,
    pub core_mode: String,
    pub local_data_plane: String,
    pub shared_data_plane: String,
    pub network: Vec<String>,
    pub ipv6: bool,
    pub interface: String,
    pub cgroup_path: String,
    pub fakeip_icmp: bool,
}

fn data_plane_or_default(value: &str) -> String {
    if value.is_empty() {
        "socket_assign".to_string()
    } else {
        value.to_string()
    }
}

/// 根据当前 eBPF 配置解析能力检查范围与数据平面。
///
/// 移植自 NetProxy src/netproxyd/internal/inbound/diagnostic.go::ResolveProbeOptions。
pub fn resolve_probe_options(
    config: &crate::options::EbpfListenerOptions,
    requested_mode: &str,
) -> Result<ProbeOptions, String> {
    let (local_enabled, shared_enabled) = config.effective_enablement();
    let mut requested = requested_mode.trim().to_lowercase();
    if requested.is_empty() {
        requested = "configured".to_string();
    }
    let core_mode = if requested == "configured" {
        if local_enabled && shared_enabled {
            "all".to_string()
        } else if shared_enabled {
            "shared".to_string()
        } else {
            "local".to_string()
        }
    } else {
        requested.clone()
    };
    match core_mode.as_str() {
        "all" | "local" | "shared" => {}
        _ => return Err(format!("eBPF 检查范围无效: {requested_mode}")),
    }
    let local_v6 = config.local.ipv6.unwrap_or(true);
    let shared_v6 = config.shared.ipv6.unwrap_or(true);
    let ipv6 = match core_mode.as_str() {
        "shared" => shared_v6,
        "all" => local_v6 || shared_v6,
        _ => local_v6,
    };
    Ok(ProbeOptions {
        requested_mode: requested,
        core_mode,
        local_data_plane: data_plane_or_default(&config.local.data_plane),
        shared_data_plane: data_plane_or_default(&config.shared.data_plane),
        network: config.network.build(),
        ipv6,
        interface: config.shared.interface.0.first().cloned().unwrap_or_default(),
        cgroup_path: config.local.cgroup_path.clone(),
        fakeip_icmp: config.fakeip_icmp == "reply",
    })
}

impl ProbeOptions {
    /// 返回 `concord tools ebpf status` 的参数（不含程序名 `concord`）。
    ///
    /// 移植自 NetProxy src/netproxyd/internal/inbound/diagnostic.go::ProbeOptions.Args。
    pub fn args(&self) -> Vec<String> {
        let mut args: Vec<String> =
            ["tools", "ebpf", "status", "--mode", self.core_mode.as_str()].iter().map(|s| s.to_string()).collect();
        let local = self.core_mode == "all" || self.core_mode == "local";
        let shared = self.core_mode == "all" || self.core_mode == "shared";
        if local {
            args.push("--local-data-plane".into());
            args.push(self.local_data_plane.clone());
            if self.local_data_plane == "cgroup" && !self.cgroup_path.is_empty() {
                args.push("--cgroup-path".into());
                args.push(self.cgroup_path.clone());
            }
        }
        if shared {
            args.push("--shared-data-plane".into());
            args.push(self.shared_data_plane.clone());
        }
        if !self.network.is_empty() {
            args.push("--network".into());
            args.push(self.network.join(","));
        }
        if !self.ipv6 {
            args.push("--ipv6=false".into());
        }
        if self.fakeip_icmp {
            args.push("--fakeip-icmp".into());
        }
        if shared && !self.interface.is_empty() {
            args.push("--interface".into());
            args.push(self.interface.clone());
        }
        args.push("--json".into());
        args
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"{"platform":"android","kernel_release":"5.10","architecture":"arm64","mode":"local",
      "local_data_plane":"socket_assign","network":["tcp","udp"],"ipv6":true,"preflight":true,
      "findings":[{"status":"PASS","scope":"common","importance":"required","feature":"bpf"},
                  {"status":"WARN","reason":"unsupported","scope":"tc","importance":"performance","feature":"tcx","detail":"d"}],
      "summary":{"pass":1,"warn":1},"result":"preflight_passed"}"#;

    #[test]
    fn parse_valid_and_format() {
        let r = parse_probe_report(OK).unwrap();
        let t = format_probe_output(&r, None);
        assert!(t.starts_with("结论: eBPF 能力预检通过，但有注意事项"));
        assert!(t.contains("本机接管方式: 套接字分配"));
        assert!(t.contains("网络协议: TCP/UDP"));
        assert!(t.contains("警告 · 网卡接管（TC） · 可选性能优化\ntcx"));
        assert!(!t.contains("bpf\n"));
        assert!(t.ends_with("仍需启动服务验证。"));
    }

    #[test]
    fn parse_rejects_invalid() {
        assert!(parse_probe_report(" ").is_err());
        assert!(parse_probe_report("{").is_err());
        for (from, to) in [
            (r#""mode":"local""#, r#""mode":"x""#),
            (r#""local_data_plane":"socket_assign""#, r#""local_data_plane":"packet_rewrite""#),
            (r#""preflight":true"#, r#""preflight":false"#),
            (r#""result":"preflight_passed""#, r#""result":"ok""#),
            (r#""status":"WARN""#, r#""status":"MAYBE""#),
        ] {
            assert!(parse_probe_report(&OK.replace(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn parse_errors_name_concord() {
        // NetProxy diagnostic.go::ParseProbeReport texts with "sing-box" replaced by "concord"
        // (docs/ebpf-config.md §3: only names that exist in sing-box alone are replaced).
        assert_eq!(parse_probe_report(" ").unwrap_err(), "concord 未返回 eBPF JSON 诊断报告");
        assert!(parse_probe_report("{").unwrap_err().starts_with("解析 concord eBPF JSON 诊断报告失败: "));
        let cases = [
            (r#""mode":"local""#, r#""mode":"x""#, r#"concord eBPF JSON 诊断报告模式无效: "x""#),
            (
                r#""local_data_plane":"socket_assign""#,
                r#""local_data_plane":"packet_rewrite""#,
                r#"concord eBPF JSON 诊断报告本机数据平面无效: "packet_rewrite""#,
            ),
            (r#""preflight":true"#, r#""preflight":false"#, "concord 未返回 eBPF 能力预检报告"),
            (r#""result":"preflight_passed""#, r#""result":"ok""#, r#"concord eBPF JSON 诊断报告结论无效: "ok""#),
            (r#""status":"WARN""#, r#""status":"MAYBE""#, r#"concord eBPF 检查项状态无效: "MAYBE""#),
        ];
        for (from, to, want) in cases {
            assert_eq!(parse_probe_report(&OK.replace(from, to)).unwrap_err(), want);
        }
        let shared = OK.replace(r#""mode":"local""#, r#""mode":"shared""#);
        assert_eq!(parse_probe_report(&shared).unwrap_err(), r#"concord eBPF JSON 诊断报告共享数据平面无效: """#);
    }

    #[test]
    fn conclusion_priority() {
        let mut r = parse_probe_report(OK).unwrap();
        assert!(format_probe_output(&r, Some("exit 1")).contains("诊断命令错误: exit 1"));
        r.summary.required_unknowns = 1;
        assert!(format_probe_output(&r, Some("e")).starts_with("结论: 部分必要检查无法确认"));
        r.summary.required_failures = 1;
        assert!(format_probe_output(&r, None).starts_with("结论: 当前检测范围缺少必要的 eBPF 能力"));
    }

    // NetProxy diagnostic.go::ResolveProbeOptions / ProbeOptions.Args
    #[test]
    fn resolve_probe_options_configured_default_local() {
        let cfg = crate::options::EbpfListenerOptions::default();
        let o = resolve_probe_options(&cfg, "").unwrap();
        assert_eq!(o.requested_mode, "configured");
        assert_eq!(o.core_mode, "local");
        assert_eq!(o.local_data_plane, "socket_assign");
        assert_eq!(o.network, vec!["tcp", "udp"]);
        assert!(o.ipv6);
        assert_eq!(
            o.args(),
            vec![
                "tools",
                "ebpf",
                "status",
                "--mode",
                "local",
                "--local-data-plane",
                "socket_assign",
                "--network",
                "tcp,udp",
                "--json"
            ]
        );
    }

    #[test]
    fn resolve_probe_options_all_and_shared() {
        let mut cfg = crate::options::EbpfListenerOptions::default();
        cfg.local.enabled = Some(true);
        cfg.local.data_plane = "cgroup".into();
        cfg.local.cgroup_path = "/sys/fs/cgroup/x".into();
        cfg.local.ipv6 = Some(false);
        cfg.shared.enabled = Some(true);
        cfg.shared.interface = crate::options::Listable(vec!["wlan0".into(), "eth0".into()]);
        cfg.shared.ipv6 = Some(false);
        cfg.fakeip_icmp = "reply".into();
        cfg.network = crate::options::NetworkList(vec!["tcp".into()]);
        let o = resolve_probe_options(&cfg, " Configured ").unwrap();
        assert_eq!(o.core_mode, "all");
        assert_eq!(
            o.args(),
            vec![
                "tools",
                "ebpf",
                "status",
                "--mode",
                "all",
                "--local-data-plane",
                "cgroup",
                "--cgroup-path",
                "/sys/fs/cgroup/x",
                "--shared-data-plane",
                "socket_assign",
                "--network",
                "tcp",
                "--ipv6=false",
                "--fakeip-icmp",
                "--interface",
                "wlan0",
                "--json"
            ]
        );
        let o = resolve_probe_options(&cfg, "shared").unwrap();
        assert_eq!(o.core_mode, "shared");
        assert!(!o.args().iter().any(|a| a == "--local-data-plane"));
        cfg.shared.ipv6 = None;
        assert!(resolve_probe_options(&cfg, "all").unwrap().ipv6);
        assert!(!resolve_probe_options(&cfg, "local").unwrap().ipv6);
    }

    #[test]
    fn resolve_probe_options_rejects_unknown_mode() {
        let cfg = crate::options::EbpfListenerOptions::default();
        assert_eq!(resolve_probe_options(&cfg, "Bogus").unwrap_err(), "eBPF 检查范围无效: Bogus");
    }
}
