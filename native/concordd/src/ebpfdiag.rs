//! eBPF diagnosis for the panel (docs/ebpf-config.md §11, Q4): concordd runs the core's preflight
//! `concord tools ebpf status --json` with the options the current settings give, checks the report
//! and turns it into readable text; raw JSON only when asked. A passed preflight does not mean the
//! listener is attached (the core's log has the runtime events). concordd changes nothing from it.
//!
//! Ported from NetProxy `src/netproxyd/internal/inbound/diagnostic.go` (ResolveProbeOptions,
//! ProbeOptions.Args, ParseProbeReport, FormatProbeOutput, probeScope), as feat/b1h-diag carries it
//! in core-ebpf-config `diagnostic.rs`; concordd reads the options from settings.ini instead of a
//! parsed listener (settings → listener is gen.rs's projection, same defaults). (When core-ebpf-config
//! is a dependency of concordd, this file keeps only `options_from_settings` and `run`.)
use std::fmt::Write as _;
use std::time::Duration;

use crate::json::{self, Value};
use crate::settings::Ini;
use crate::util::Paths;

/// diagnostic.go::ProbeOptions
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProbeOptions {
    pub core_mode: String,
    pub local_data_plane: String,
    pub shared_data_plane: String,
    pub network: Vec<String>,
    pub ipv6: bool,
    pub interface: String,
    pub cgroup_path: String,
    pub fakeip_icmp: bool,
}

/// diagnostic.go::ResolveProbeOptions over settings.ini (missing keys: settings.def defaults).
/// `requested`: "" / "configured" (from the two paths' switches), or all / local / shared.
pub fn options_from_settings(ini: &Ini, requested: &str) -> Result<ProbeOptions, String> {
    let sv = |k: &str| {
        let v = ini.get(k);
        if ini.raw(k).is_some() && !v.is_empty() {
            v
        } else {
            crate::settings::def_default(crate::settings::DEF, k).unwrap_or_default()
        }
    };
    let on = |k: &str| sv(k) == "1";
    let (local, shared) = (on("EBPF_LOCAL_ENABLED"), on("EBPF_SHARED_ENABLED"));
    let req = requested.trim().to_ascii_lowercase();
    let mode = match req.as_str() {
        "" | "configured" => {
            if local && shared {
                "all"
            } else if shared {
                "shared"
            } else {
                "local"
            }
        }
        "all" | "local" | "shared" => req.as_str(),
        _ => return Err(format!("eBPF 检查范围无效: {requested}")),
    }
    .to_string();
    let (l6, s6) = (on("EBPF_LOCAL_IPV6"), on("EBPF_SHARED_IPV6"));
    let ipv6 = match mode.as_str() {
        "shared" => s6,
        "all" => l6 || s6,
        _ => l6,
    };
    let plane = |k: &str| {
        let v = sv(k);
        if v.is_empty() {
            "socket_assign".to_string()
        } else {
            v
        }
    };
    let mut network: Vec<String> = sv("EBPF_NETWORK").split_whitespace().map(str::to_string).collect();
    if network.is_empty() {
        network = vec!["tcp".into(), "udp".into()];
    }
    Ok(ProbeOptions {
        core_mode: mode,
        local_data_plane: plane("EBPF_LOCAL_DATA_PLANE"),
        shared_data_plane: plane("EBPF_SHARED_DATA_PLANE"),
        network,
        ipv6,
        interface: sv("EBPF_SHARED_INTERFACE").split_whitespace().next().unwrap_or("").to_string(),
        cgroup_path: sv("EBPF_LOCAL_CGROUP_PATH"),
        fakeip_icmp: sv("EBPF_FAKEIP_ICMP") == "reply",
    })
}

impl ProbeOptions {
    /// diagnostic.go::ProbeOptions.Args (without the program name)
    pub fn args(&self) -> Vec<String> {
        let mut a: Vec<String> =
            ["tools", "ebpf", "status", "--mode", &self.core_mode].iter().map(|s| s.to_string()).collect();
        let local = self.core_mode == "all" || self.core_mode == "local";
        let shared = self.core_mode == "all" || self.core_mode == "shared";
        if local {
            a.push("--local-data-plane".into());
            a.push(self.local_data_plane.clone());
            if self.local_data_plane == "cgroup" && !self.cgroup_path.is_empty() {
                a.push("--cgroup-path".into());
                a.push(self.cgroup_path.clone());
            }
        }
        if shared {
            a.push("--shared-data-plane".into());
            a.push(self.shared_data_plane.clone());
        }
        if !self.network.is_empty() {
            a.push("--network".into());
            a.push(self.network.join(","));
        }
        if !self.ipv6 {
            a.push("--ipv6=false".into());
        }
        if self.fakeip_icmp {
            a.push("--fakeip-icmp".into());
        }
        if shared && !self.interface.is_empty() {
            a.push("--interface".into());
            a.push(self.interface.clone());
        }
        a.push("--json".into());
        a
    }
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn n(v: Option<&Value>, k: &str) -> u64 {
    match v.and_then(|x| x.get(k)) {
        Some(Value::Num(x)) if *x >= 0.0 => *x as u64,
        _ => 0,
    }
}

/// diagnostic.go::ParseProbeReport: the checks, then the report as read
pub fn parse_report(raw: &str) -> Result<Value, String> {
    if raw.trim().is_empty() {
        return Err("concord 未返回 eBPF JSON 诊断报告".into());
    }
    let r = json::parse(raw.trim()).map_err(|e| format!("解析 concord eBPF JSON 诊断报告失败: {e}"))?;
    let mode = s(&r, "mode");
    if !matches!(mode.as_str(), "all" | "local" | "shared") {
        return Err(format!("concord eBPF JSON 诊断报告模式无效: {mode:?}"));
    }
    let lp = s(&r, "local_data_plane");
    if matches!(mode.as_str(), "all" | "local") && !matches!(lp.as_str(), "cgroup" | "socket_assign") {
        return Err(format!("concord eBPF JSON 诊断报告本机数据平面无效: {lp:?}"));
    }
    let sp = s(&r, "shared_data_plane");
    if matches!(mode.as_str(), "all" | "shared") && !matches!(sp.as_str(), "packet_rewrite" | "socket_assign") {
        return Err(format!("concord eBPF JSON 诊断报告共享数据平面无效: {sp:?}"));
    }
    if !matches!(r.get("preflight"), Some(Value::Bool(true))) {
        return Err("concord 未返回 eBPF 能力预检报告".into());
    }
    let res = s(&r, "result");
    if !matches!(res.as_str(), "preflight_passed" | "inconclusive" | "unsupported") {
        return Err(format!("concord eBPF JSON 诊断报告结论无效: {res:?}"));
    }
    for f in r.get("findings").and_then(Value::as_arr).map(Vec::as_slice).unwrap_or(&[]) {
        let st = s(f, "status");
        if !matches!(st.as_str(), "PASS" | "WARN" | "FAIL" | "UNKNOWN") {
            return Err(format!("concord eBPF 检查项状态无效: {st:?}"));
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

/// diagnostic.go::FormatProbeOutput (`probe_err`: the command's error, if any)
pub fn format_report(r: &Value, probe_err: Option<&str>) -> String {
    let sm = r.get("summary");
    let (pass, warn, fail, unknown) = (n(sm, "pass"), n(sm, "warn"), n(sm, "fail"), n(sm, "unknown"));
    let (req_fail, req_unknown) = (n(sm, "required_failures"), n(sm, "required_unknowns"));
    let result = s(r, "result");
    let conclusion = if result == "unsupported" || req_fail > 0 {
        "当前检测范围缺少必要的 eBPF 能力"
    } else if result == "inconclusive" || req_unknown > 0 {
        "部分必要检查无法确认，尚不能判断是否可用"
    } else if probe_err.is_some() {
        "诊断命令未正常完成，不能确认预检通过"
    } else if warn + fail + unknown > 0 {
        "eBPF 能力预检通过，但有注意事项"
    } else {
        "eBPF 能力预检通过"
    };
    let mut b = String::new();
    let _ = writeln!(b, "结论: {conclusion}");
    let _ = writeln!(b, "检测范围: {}", probe_scope(&s(r, "mode")));
    for (k, label) in [("kernel_release", "内核版本"), ("architecture", "设备架构")] {
        let v = s(r, k);
        if !v.is_empty() {
            let _ = writeln!(b, "{label}: {v}");
        }
    }
    let lp = s(r, "local_data_plane");
    if !lp.is_empty() {
        let _ = writeln!(b, "本机接管方式: {}", plane_name(&lp));
    }
    let sp = s(r, "shared_data_plane");
    if !sp.is_empty() {
        let _ = writeln!(b, "共享网络接管方式: {}", plane_name(&sp));
    }
    let nets: Vec<String> = r
        .get("network")
        .and_then(Value::as_arr)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    let _ = writeln!(b, "网络协议: {}", nets.join("/").to_uppercase());
    let _ = writeln!(b, "IPv6: {}", if matches!(r.get("ipv6"), Some(Value::Bool(true))) { "检测" } else { "不检测" });
    let _ = writeln!(b, "\n检查统计: 通过 {pass} 项，警告 {warn} 项，失败 {fail} 项，未确认 {unknown} 项");
    for f in r.get("findings").and_then(Value::as_arr).map(Vec::as_slice).unwrap_or(&[]) {
        let status = match s(f, "status").as_str() {
            "PASS" => continue,
            "WARN" => "警告",
            "FAIL" => "失败",
            "UNKNOWN" => "未确认",
            _ => "",
        };
        let importance = if s(f, "importance") == "performance" { "可选性能优化" } else { "必要能力" };
        let _ = write!(b, "\n{status} · {} · {importance}\n{}\n", probe_scope(&s(f, "scope")), s(f, "feature"));
        let reason = reason_text(&s(f, "reason"));
        if !reason.is_empty() {
            let _ = writeln!(b, "{reason}");
        }
        let d = s(f, "detail");
        if !d.is_empty() {
            let _ = writeln!(b, "{d}");
        }
    }
    if let Some(e) = probe_err {
        if result == "preflight_passed" {
            let _ = writeln!(b, "\n诊断命令错误: {e}");
        }
    }
    if matches!(r.get("exact_object_load"), Some(Value::Bool(true))) {
        b.push_str("\n已检查所选 eBPF 程序能否加载，尚未验证实际挂载与网络接管。\n");
    } else {
        b.push_str("\n本次仅检查基础能力，程序加载、实际挂载与网络接管仍需启动服务验证。\n");
    }
    b.trim().to_string()
}

/// The core's answer when it has no `tools ebpf status` yet (clap / its own usage text)
pub fn not_implemented(out: &str) -> bool {
    let o = out.to_ascii_lowercase();
    [
        "unrecognized subcommand",
        "unknown command",
        "unknown subcommand",
        "no such subcommand",
        "unexpected argument",
        "invalid subcommand",
    ]
    .iter()
    .any(|k| o.contains(k))
}

/// The answer for the panel: readable text, or the raw report (`raw`)
pub enum Diag {
    Text(String),
    Raw(String),
}

/// `concordd ebpf status|diag [--json] [all|local|shared]`: the preflight for the current settings
/// in the terminal (the panel's ?a=ebpf_diag); status and diag are the same report (was the
/// kited-era `GET /ebpf` view and the helper rules, NetProxy has neither)
pub fn main(p: &Paths, args: &[String]) -> i32 {
    const USAGE: &str = "usage: concordd ebpf status|diag [--json] [all|local|shared]";
    if !matches!(args.first().map(String::as_str), Some("status" | "diag")) {
        println!("{USAGE}");
        return 1;
    }
    let raw = args.iter().any(|a| a == "--json");
    let scope = args[1..].iter().find(|a| !a.starts_with("--")).map(String::as_str).unwrap_or("");
    let ini = Ini::load(&p.dir.join("settings.ini"));
    match run(p, &ini, scope, raw) {
        Ok(Diag::Raw(r)) => {
            println!("{r}");
            0
        }
        Ok(Diag::Text(t)) => {
            print!("{}", if t.ends_with('\n') { t } else { format!("{t}\n") });
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

/// Run the preflight for the current settings (`requested`: see options_from_settings)
pub fn run(p: &Paths, ini: &Ini, requested: &str, raw: bool) -> Result<Diag, String> {
    let opts = options_from_settings(ini, requested)?;
    let bin = p.bin("concord");
    if !bin.is_file() {
        return Err(format!("找不到核心 {}，无法执行 eBPF 诊断", bin.display()));
    }
    let mut c = p.core_cmd("");
    c.args(opts.args());
    let o = crate::util::run_limited(c, None, Duration::from_secs(20));
    if o.timed_out {
        return Err("eBPF 诊断超时（20 秒），已终止".into());
    }
    let both = format!("{}\n{}", o.stdout, o.stderr);
    if o.code != 0 && o.stdout.trim().is_empty() {
        if not_implemented(&both) {
            return Err("核心还没有 `concord tools ebpf status` 子命令（eBPF 预检尚未实现），暂时无法诊断".into());
        }
        let why = crate::util::tail_lines(o.stderr.trim(), 3);
        return Err(if why.is_empty() {
            format!("eBPF 诊断失败（退出码 {}）", o.code)
        } else {
            format!("eBPF 诊断失败：{why}")
        });
    }
    let r = parse_report(&o.stdout)?;
    if raw {
        return Ok(Diag::Raw(json::compact(&r)));
    }
    let err = (o.code != 0).then(|| {
        let e = crate::util::tail_lines(o.stderr.trim(), 2);
        if e.is_empty() {
            format!("退出码 {}", o.code)
        } else {
            e
        }
    });
    Ok(Diag::Text(format_report(&r, err.as_deref())))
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
    fn ebpf_diag_parse_and_format() {
        let r = parse_report(OK).unwrap();
        let t = format_report(&r, None);
        assert!(t.starts_with("结论: eBPF 能力预检通过，但有注意事项"), "{t}");
        assert!(t.contains("检测范围: 本机应用流量") && t.contains("本机接管方式: 套接字分配"), "{t}");
        assert!(t.contains("网络协议: TCP/UDP") && t.contains("警告 · 网卡接管（TC） · 可选性能优化\ntcx"), "{t}");
        assert!(t.contains("内核不支持所需能力") && t.ends_with("仍需启动服务验证。"), "{t}");
        for (from, to) in [
            (r#""mode":"local""#, r#""mode":"x""#),
            (r#""local_data_plane":"socket_assign""#, r#""local_data_plane":"packet_rewrite""#),
            (r#""preflight":true"#, r#""preflight":false"#),
            (r#""result":"preflight_passed""#, r#""result":"ok""#),
            (r#""status":"WARN""#, r#""status":"MAYBE""#),
        ] {
            assert!(parse_report(&OK.replace(from, to)).is_err(), "{to}");
        }
        assert!(parse_report("").is_err() && parse_report("not json").is_err());
        let r = parse_report(&OK.replace(r#""summary":{"pass":1,"warn":1}"#, r#""summary":{"required_unknowns":1}"#))
            .unwrap();
        assert!(format_report(&r, Some("e")).starts_with("结论: 部分必要检查无法确认"));
    }

    #[test]
    fn ebpf_diag_options_from_settings() {
        // fresh install: local only, socket_assign, tcp+udp, IPv6 on
        let o = options_from_settings(&Ini::parse(""), "").unwrap();
        assert_eq!(
            o.args(),
            [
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
        let ini = Ini::parse(
            "EBPF_SHARED_ENABLED=1\nEBPF_LOCAL_DATA_PLANE=cgroup\nEBPF_LOCAL_CGROUP_PATH=/sys/fs/cgroup/x\nEBPF_NETWORK=tcp\nEBPF_LOCAL_IPV6=0\nEBPF_SHARED_IPV6=0\nEBPF_FAKEIP_ICMP=reply\nEBPF_SHARED_INTERFACE=\"wlan2 ap0\"\n",
        );
        let o = options_from_settings(&ini, "configured").unwrap();
        assert_eq!(
            o.args(),
            [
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
                "wlan2",
                "--json"
            ]
        );
        let o = options_from_settings(&Ini::parse("EBPF_LOCAL_ENABLED=0\nEBPF_SHARED_ENABLED=1\n"), "").unwrap();
        assert_eq!(o.core_mode, "shared");
        assert!(options_from_settings(&Ini::parse(""), "bogus").is_err());
        assert!(not_implemented("error: unrecognized subcommand 'tools'"));
        assert!(!not_implemented("permission denied"));
    }
}
