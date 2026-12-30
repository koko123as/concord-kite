//! eBPF preflight report parsing and readable text, for concordd (wired in by B3).
//!
//! Ported from NetProxy `src/netproxyd/internal/inbound/diagnostic.go` (ProbeReport, ParseProbeReport,
//! FormatProbeOutput, probeScope). Pure data: running `concord tools ebpf status --json` is the caller's
//! job; a preflight pass does not mean the listener is attached (startup log / records are authoritative).

use serde::{Deserialize, Deserializer};
use std::fmt::Write as _;

/// Go `encoding/json/v2` unmarshals a JSON `null` into the field's zero value without an error
/// (diagnostic.go:175 `json.Unmarshal`); serde would refuse it for a `String` / `bool` / struct.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// The same for a slice and its elements (`["tcp", null]` is `["tcp", ""]` in Go, `[null]` a zero
/// `ProbeFinding`).
fn nullable_items<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<Option<T>>>::deserialize(d)?
        .unwrap_or_default()
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

/// Go only unmarshals a JSON object (or `null`) into a struct; serde's derived struct visitor also
/// takes an array by position. Reject an array where the report, its `summary` or a finding is.
fn arrays_in_struct_places(v: &serde_json::Value) -> Option<&'static str> {
    use serde_json::Value;
    let obj = |v: &Value| matches!(v, Value::Object(_) | Value::Null);
    if !obj(v) {
        return v.is_array().then_some("ProbeReport");
    }
    if v.get("summary").is_some_and(|s| s.is_array()) {
        return Some("ProbeSummary");
    }
    if let Some(Value::Array(fs)) = v.get("findings") {
        if fs.iter().any(Value::is_array) {
            return Some("ProbeFinding");
        }
    }
    None
}

/// diagnostic.go::ProbeReport — stable report of `tools ebpf status --json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ProbeReport {
    #[serde(deserialize_with = "nullable")]
    pub platform: String,
    #[serde(deserialize_with = "nullable")]
    pub kernel_release: String,
    #[serde(deserialize_with = "nullable")]
    pub architecture: String,
    #[serde(deserialize_with = "nullable")]
    pub mode: String,
    #[serde(deserialize_with = "nullable")]
    pub local_data_plane: String,
    #[serde(deserialize_with = "nullable")]
    pub shared_data_plane: String,
    #[serde(deserialize_with = "nullable_items")]
    pub network: Vec<String>,
    #[serde(deserialize_with = "nullable")]
    pub ipv6: bool,
    #[serde(deserialize_with = "nullable_items")]
    pub findings: Vec<ProbeFinding>,
    #[serde(deserialize_with = "nullable")]
    pub preflight: bool,
    #[serde(deserialize_with = "nullable")]
    pub exact_object_load: bool,
    #[serde(deserialize_with = "nullable")]
    pub summary: ProbeSummary,
    #[serde(deserialize_with = "nullable")]
    pub result: String,
}

/// diagnostic.go::ProbeFinding
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ProbeFinding {
    #[serde(deserialize_with = "nullable")]
    pub status: String,
    #[serde(deserialize_with = "nullable")]
    pub reason: String,
    #[serde(deserialize_with = "nullable")]
    pub scope: String,
    #[serde(deserialize_with = "nullable")]
    pub importance: String,
    #[serde(deserialize_with = "nullable")]
    pub feature: String,
    #[serde(deserialize_with = "nullable")]
    pub detail: String,
}

/// diagnostic.go::ProbeSummary (Go `int`, 64-bit on every target the module ships for: a negative
/// count is read as is, one past `i64::MAX` or a fraction like `1.0` is an unmarshal error)
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ProbeSummary {
    #[serde(deserialize_with = "nullable")]
    pub pass: i64,
    #[serde(deserialize_with = "nullable")]
    pub warn: i64,
    #[serde(deserialize_with = "nullable")]
    pub fail: i64,
    #[serde(deserialize_with = "nullable")]
    pub unknown: i64,
    #[serde(deserialize_with = "nullable")]
    pub required_failures: i64,
    #[serde(deserialize_with = "nullable")]
    pub required_unknowns: i64,
    #[serde(deserialize_with = "nullable")]
    pub required_issues: i64,
}

/// diagnostic.go::ParseProbeReport
pub fn parse_probe_report(raw: &str) -> Result<ProbeReport, String> {
    if raw.trim().is_empty() {
        return Err("concord 未返回 eBPF JSON 诊断报告".into());
    }
    let fail = |e: &dyn std::fmt::Display| format!("解析 concord eBPF JSON 诊断报告失败: {e}");
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| fail(&e))?;
    if let Some(ty) = arrays_in_struct_places(&v) {
        return Err(fail(&format_args!("invalid type: sequence, expected struct {ty}")));
    }
    // From the text again, not from `v`: a duplicate key is an error in Go (json/v2) and in the
    // derived struct, while `serde_json::Value` would keep the last one.
    let r: ProbeReport = serde_json::from_str::<Option<ProbeReport>>(raw).map_err(|e| fail(&e))?.unwrap_or_default();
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
    } else if s.warn.wrapping_add(s.fail).wrapping_add(s.unknown) > 0 {
        // Go int addition wraps (diagnostic.go:213); a plain `+` would panic on overflow in debug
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

    /// diagnostic.go:175 `json.Unmarshal` (encoding/json/v2) into ProbeReport, case by case. The
    /// expected results were recorded from NetProxy dfa0788 diagnostic.go::ParseProbeReport built with
    /// Go 1.26 GOEXPERIMENT=jsonv2 (outside the repository); a library's own error text after
    /// "失败: " differs between Go and serde and is not compared.
    #[test]
    fn unmarshal_follows_go_json_v2() {
        const PARSE: &str = "解析 concord eBPF JSON 诊断报告失败: ";
        let ok =
            |from: &str, to: &str| parse_probe_report(&OK.replace(from, to)).unwrap_or_else(|e| panic!("{to}: {e}"));
        let parse_err = |from: &str, to: &str| {
            let e = parse_probe_report(&OK.replace(from, to)).unwrap_err();
            assert!(e.starts_with(PARSE), "{to}: {e}");
        };
        // null is the zero value, not an error (strings, bools, the summary, a slice, its elements)
        assert_eq!(ok(r#""detail":"d""#, r#""detail":null"#).findings[1].detail, "");
        assert_eq!(ok(r#""platform":"android""#, r#""platform":null"#).platform, "");
        assert!(!ok(r#""ipv6":true"#, r#""ipv6":null"#).ipv6);
        assert_eq!(ok(r#""summary":{"pass":1,"warn":1}"#, r#""summary":null"#).summary, ProbeSummary::default());
        assert!(ok(r#""findings":["#, r#""findings":null,"x":["#).findings.is_empty());
        assert_eq!(ok(r#""network":["tcp","udp"]"#, r#""network":["tcp",null]"#).network, ["tcp", ""]);
        assert_eq!(ok(r#""pass":1"#, r#""pass":null"#).summary.pass, 0);
        // a null that zeroes a checked field fails the check, not the unmarshal
        let e = parse_probe_report(&OK.replace(r#""mode":"local""#, r#""mode":null"#)).unwrap_err();
        assert_eq!(e, r#"concord eBPF JSON 诊断报告模式无效: """#);
        let e = parse_probe_report(&OK.replace(r#""findings":["#, r#""findings":[null,"#)).unwrap_err();
        assert_eq!(e, r#"concord eBPF 检查项状态无效: """#);
        assert_eq!(parse_probe_report("null").unwrap_err(), r#"concord eBPF JSON 诊断报告模式无效: """#);
        assert_eq!(parse_probe_report("{}").unwrap_err(), r#"concord eBPF JSON 诊断报告模式无效: """#);
        // summary counts are Go int: negative read as is; past i64, fractions, strings are errors
        assert_eq!(ok(r#""pass":1"#, r#""pass":-1"#).summary.pass, -1);
        assert_eq!(ok(r#""pass":1"#, r#""pass":9223372036854775807"#).summary.pass, i64::MAX);
        for to in [r#""pass":18446744073709551615"#, r#""pass":1e2"#, r#""pass":"1""#] {
            parse_err(r#""pass":1"#, to);
        }
        parse_err(r#""warn":1"#, r#""warn":1.0"#);
        // wrong JSON types are errors (no coercion)
        parse_err(r#""ipv6":true"#, r#""ipv6":"yes""#);
        parse_err(r#""ipv6":true"#, r#""ipv6":1"#);
        parse_err(r#""preflight":true"#, r#""preflight":"true""#);
        parse_err(r#""network":["tcp","udp"]"#, r#""network":["tcp",1]"#);
        parse_err(r#""network":["tcp","udp"]"#, r#""network":"tcp""#);
        // an array where a struct is: error (serde alone would fill the struct by position)
        assert!(parse_probe_report("[]").unwrap_err().starts_with(PARSE));
        parse_err(r#""summary":{"pass":1,"warn":1}"#, r#""summary":[1,1]"#);
        parse_err(r#"{"status":"PASS","scope":"common","importance":"required","feature":"bpf"}"#, r#"["PASS"]"#);
        // duplicate names are an error (json/v2), names are case-sensitive, unknown names ignored
        parse_err(r#""mode":"local""#, r#""mode":"x","mode":"local""#);
        let e = parse_probe_report(&OK.replace(r#""mode":"local""#, r#""Mode":"local""#)).unwrap_err();
        assert_eq!(e, r#"concord eBPF JSON 诊断报告模式无效: """#);
        assert_eq!(ok(r#""platform""#, r#""extra":{"a":[1,2]},"platform""#), parse_probe_report(OK).unwrap());
        // surrounding white space is fine, anything after the value is not
        assert_eq!(parse_probe_report(&format!("  {OK}  ")).unwrap(), parse_probe_report(OK).unwrap());
        assert!(parse_probe_report(&format!("{OK} x")).unwrap_err().starts_with(PARSE));
    }

    /// diagnostic.go:204 FormatProbeOutput, whole text, against the Go reference (same recording as
    /// above): a FAIL / UNKNOWN / WARN mix with an unknown reason and scope, the exact-object-load
    /// tail, the command-error line, a negative count.
    #[test]
    fn format_matches_go_reference() {
        let raw = r#"{"mode":"shared","shared_data_plane":"packet_rewrite","network":["udp"],"ipv6":false,"preflight":true,"exact_object_load":true,"findings":[{"status":"FAIL","reason":"not_permitted","scope":"shared","importance":"required","feature":"sched_cls"},{"status":"UNKNOWN","reason":"verifier_rejected","scope":"icmp_echo_reply","feature":"x","detail":""},{"status":"WARN","reason":"weird","scope":"zzz","importance":"performance","feature":"y","detail":"multi\nline"}],"summary":{"pass":0,"warn":1,"fail":1,"unknown":1},"result":"preflight_passed"}"#;
        let r = parse_probe_report(raw).unwrap();
        let want = "结论: eBPF 能力预检通过，但有注意事项\n检测范围: 热点与共享网络\n共享网络接管方式: 数据包重写\n网络协议: UDP\nIPv6: 不检测\n\n检查统计: 通过 0 项，警告 1 项，失败 1 项，未确认 1 项\n\n失败 · 热点与共享网络 · 必要能力\nsched_cls\n权限不足，请检查 Root 授权和系统安全策略。\n\n未确认 · ICMP 应答 · 必要能力\nx\n内核拒绝加载 eBPF 程序，请结合核心日志排查。\n\n警告 · zzz · 可选性能优化\ny\nmulti\nline\n\n已检查所选 eBPF 程序能否加载，尚未验证实际挂载与网络接管。";
        assert_eq!(format_probe_output(&r, None), want);
        let with_err = format_probe_output(&r, Some("e1"));
        assert!(with_err.starts_with("结论: 诊断命令未正常完成，不能确认预检通过\n"), "{with_err}");
        assert!(
            with_err.ends_with(
                "multi\nline\n\n诊断命令错误: e1\n\n已检查所选 eBPF 程序能否加载，尚未验证实际挂载与网络接管。"
            ),
            "{with_err}"
        );
        let r = parse_probe_report(&OK.replace(r#""pass":1"#, r#""pass":-1"#)).unwrap();
        assert!(format_probe_output(&r, None).contains("检查统计: 通过 -1 项，警告 1 项"));
        // warn + fail + unknown wraps like Go int: i64::MAX + 1 + 0 is negative, so no 注意事项
        let max = OK.replace(r#""warn":1"#, r#""warn":9223372036854775807,"fail":1"#);
        assert!(format_probe_output(&parse_probe_report(&max).unwrap(), None).starts_with("结论: eBPF 能力预检通过\n"));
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
