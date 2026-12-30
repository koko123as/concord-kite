//! eBPF diagnosis for the panel (docs/ebpf-config.md §11, Q4): concordd runs the core's preflight
//! `concord tools ebpf status --json` with the options the current settings give, checks the report
//! and turns it into readable text; raw JSON only when asked. A passed preflight does not mean the
//! listener is attached (the core's log has the runtime events). concordd changes nothing from it.
//!
//! Ported from NetProxy `src/netproxyd/internal/inbound/diagnostic.go` (ResolveProbeOptions,
//! ProbeOptions.Args, ParseProbeReport, FormatProbeOutput, probeScope), as feat/b1h-diag carries it
//! in core-ebpf-config `diagnostic.rs`; concordd reads the options from settings.ini instead of a
//! parsed listener (settings → listener is gen.rs's projection, same defaults). The report is read and
//! worded by core-ebpf-config (`parse_probe_report` / `format_probe_output`, one copy of
//! ParseProbeReport / FormatProbeOutput); this file keeps the options, the command and `--json`.
use std::time::Duration;

use core_ebpf_config::diagnostic::{format_probe_output, parse_probe_report};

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
    /// The core's stdout exactly as it wrote it (NetProxy host/ebpf.go:43-46 `content := probeOutput`).
    Raw(String),
    /// `raw` and the report did not parse: NetProxy host/ebpf.go:28-41 answers `ebpf.status_invalid`
    /// with the parse error as the message and the core's output as `data.content`.
    Invalid { error: String, content: String },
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
            print!("{r}");
            0
        }
        Ok(Diag::Invalid { error, content }) => {
            eprintln!("ERROR: {error}");
            print!("{content}");
            1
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
    // Q-H (docs/open-questions.md), NetProxy host/ebpf.go:28-46: the report is parsed first in
    // both modes; `raw` then hands the core's stdout on as is, and a report that does not parse
    // comes back with that output attached
    let r = match parse_probe_report(&o.stdout) {
        Ok(r) => r,
        Err(error) if raw => return Ok(Diag::Invalid { error, content: o.stdout }),
        Err(e) => return Err(e),
    };
    if raw {
        return Ok(Diag::Raw(o.stdout));
    }
    let err = (o.code != 0).then(|| {
        let e = crate::util::tail_lines(o.stderr.trim(), 2);
        if e.is_empty() {
            format!("退出码 {}", o.code)
        } else {
            e
        }
    });
    Ok(Diag::Text(format_probe_output(&r, err.as_deref())))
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
        let r = parse_probe_report(OK).unwrap();
        let t = format_probe_output(&r, None);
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
            assert!(parse_probe_report(&OK.replace(from, to)).is_err(), "{to}");
        }
        assert!(parse_probe_report("").is_err() && parse_probe_report("not json").is_err());
        let r =
            parse_probe_report(&OK.replace(r#""summary":{"pass":1,"warn":1}"#, r#""summary":{"required_unknowns":1}"#))
                .unwrap();
        assert!(format_probe_output(&r, Some("e")).starts_with("结论: 部分必要检查无法确认"));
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

    /// A data directory whose bin/concord prints `stdout` and exits with `code` (the core the
    /// preflight runs); one directory per call.
    fn stub_paths(stdout: &str, code: i32) -> Paths {
        use std::os::unix::fs::PermissionsExt;
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("concordd-ebpfdiag-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("out"), stdout).unwrap();
        let core = d.join("bin/concord");
        std::fs::write(&core, format!("#!/bin/sh\ncat '{}'\nexit {code}\n", d.join("out").display())).unwrap();
        std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o755)).unwrap();
        Paths { dir: d.clone(), run: d.join("run"), ..Paths::from_env() }
    }

    // Q-H: NetProxy host/ebpf.go:43-46 `content := probeOutput` — the raw answer is the core's
    // stdout byte for byte (whitespace, newlines, unknown fields), not a re-encoding of it
    #[test]
    fn ebpf_diag_raw_keeps_the_core_report() {
        let raw = format!("\n{}\n", OK.replace(r#""platform""#, r#""extra":{"b":[1,2]},"platform""#));
        assert!(parse_probe_report(&raw).is_ok());
        let p = stub_paths(&raw, 0);
        match run(&p, &Ini::default(), "", true) {
            Ok(Diag::Raw(r)) => assert_eq!(r, raw),
            _ => panic!("expected the raw report"),
        }
    }

    // Q-H: NetProxy host/ebpf.go:28-41 — with `raw`, a report that does not parse is an error whose
    // content is the core's output as written; without `raw` it stays a plain error
    #[test]
    fn ebpf_diag_raw_invalid_report_carries_the_output() {
        let p = stub_paths("not json\n", 0);
        match run(&p, &Ini::default(), "", true) {
            Ok(Diag::Invalid { error, content }) => {
                assert_eq!(content, "not json\n");
                assert_eq!(Err(error), parse_probe_report("not json\n").map(|_| ()));
            }
            _ => panic!("expected an invalid-report answer"),
        }
        assert!(run(&p, &Ini::default(), "", false).is_err());
    }

    /// The panel text is core-ebpf-config's (one FormatProbeOutput): what concordd printed before
    /// it took the crate's parser, for the report the test stub core answers with.
    #[test]
    fn ebpf_diag_text_unchanged_for_the_stub_report() {
        let t = format_probe_output(&parse_probe_report(OK).unwrap(), None);
        let want = "结论: eBPF 能力预检通过，但有注意事项\n检测范围: 本机应用流量\n内核版本: 5.10\n设备架构: arm64\n本机接管方式: 套接字分配\n网络协议: TCP/UDP\nIPv6: 检测\n\n检查统计: 通过 1 项，警告 1 项，失败 0 项，未确认 0 项\n\n警告 · 网卡接管（TC） · 可选性能优化\ntcx\n内核不支持所需能力，请核对内核配置或更换支持的内核。\nd\n\n本次仅检查基础能力，程序加载、实际挂载与网络接管仍需启动服务验证。";
        assert_eq!(t, want);
    }
}
