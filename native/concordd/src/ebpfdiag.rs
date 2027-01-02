//! eBPF diagnosis for the panel (docs/ebpf-config.md §11, Q4): concordd runs the core's preflight
//! `concord tools ebpf status --json` with the options the current settings give, checks the report
//! and turns it into readable text; raw JSON only when asked. A passed preflight does not mean the
//! listener is attached (the core's log has the runtime events). concordd changes nothing from it.
//!
//! Ported from NetProxy `src/netproxyd/internal/inbound/diagnostic.go` (ResolveProbeOptions,
//! ProbeOptions.Args, ParseProbeReport, FormatProbeOutput, probeScope), as feat/b1h-diag carries it
//! in core-ebpf-config `diagnostic.rs`; concordd reads the options from settings.ini instead of a
//! parsed listener (settings → listener is gen.rs's projection, same defaults). The report is parsed by
//! core-ebpf-config (`parse_probe_report`, ParseProbeReport); the readable text and the verdict are
//! concordd's reading of it (ebpfview.rs: 可用 / 可用但有注意事项 / 无法确认 / 不可用, Chinese
//! findings, the checks concordd measures itself, fake IPv6; docs/open-questions.md「eBPF 诊断结论」).
//! This file keeps the options, the command and `--json`.
use std::time::Duration;

use core_ebpf_config::diagnostic::{parse_probe_report, ProbeReport};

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
        // r14 A4-2: an empty interface list is empty, as gen reads it (settings::gen_value)
        interface: crate::settings::gen_value(ini, "EBPF_SHARED_INTERFACE")
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string(),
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

/// host/ebpf.go ProbeEBPF's answer `data` (:47-52): the requested scope, `raw`, the content the
/// panel shows (the core's stdout as is with `raw`, else FormatProbeOutput) and the report.
#[derive(Debug, Clone, PartialEq)]
pub struct ProbeData {
    /// ProbeOptions.RequestedMode (diagnostic.go:31-34: lower-cased, "" is "configured")
    pub mode: String,
    pub raw: bool,
    pub content: String,
    pub report: ProbeReport,
    /// the core's stdout the report was parsed from (handed on as `report` by the API)
    pub report_json: String,
}

/// ProbeEBPF's structured errors (host/ebpf.go), plus the run that did not finish in time.
#[derive(Debug, Clone, PartialEq)]
pub enum DiagError {
    /// :20-23 `ebpf.status_failed` (ResolveProbeOptions refused the scope), no data
    StatusFailed(String),
    /// :28-41 `ebpf.status_invalid`: the report did not parse; `message` is the parse error,
    /// data is `{raw, content}`
    Invalid { message: String, raw: bool, content: String },
    /// :53-55 `ebpf.unsupported` ("eBPF 能力检查未通过"): the command failed or the result is not
    /// preflight_passed; data as a passed answer
    Unsupported(ProbeData),
    /// the run hit concordd's time limit (:25-27 the context's error, no data): api.timeout
    Aborted(String),
}

/// host/ebpf.go:54
pub const UNSUPPORTED: &str = "eBPF 能力检查未通过";
/// host/ebpf.go:30
const UNREADABLE: &str = "无法读取 eBPF 诊断报告，请检查内核版本与核心日志。";
/// host/ebpf.go:32
const COMMAND_FAILED: &str = "eBPF 诊断命令未能完成，请检查核心文件与 Root 权限。\n";

impl DiagError {
    /// NetProxy's result code (host/ebpf.go)
    pub fn code(&self) -> &'static str {
        match self {
            DiagError::StatusFailed(_) => "ebpf.status_failed",
            DiagError::Invalid { .. } => "ebpf.status_invalid",
            DiagError::Unsupported(_) => "ebpf.unsupported",
            DiagError::Aborted(_) => "api.timeout",
        }
    }
    pub fn message(&self) -> &str {
        match self {
            DiagError::StatusFailed(m) | DiagError::Aborted(m) => m,
            DiagError::Invalid { message, .. } => message,
            DiagError::Unsupported(_) => UNSUPPORTED,
        }
    }
    /// `data.content`, when the error carries one
    pub fn content(&self) -> Option<&str> {
        match self {
            DiagError::Invalid { content, .. } => Some(content),
            DiagError::Unsupported(d) => Some(&d.content),
            _ => None,
        }
    }
}

/// `concordd ebpf status|diag [--json] [all|local|shared]`: the preflight for the current settings
/// in the terminal (the panel's ?a=ebpf_diag); status and diag are the same report (was the
/// kited-era `GET /ebpf` view and the helper rules, NetProxy has neither). The content goes to
/// stdout, a structured error's message to stderr with exit code 1.
pub fn main(p: &Paths, args: &[String]) -> i32 {
    const USAGE: &str = "usage: concordd ebpf status|diag [--json] [all|local|shared]";
    if !matches!(args.first().map(String::as_str), Some("status" | "diag")) {
        println!("{USAGE}");
        return 1;
    }
    let raw = args.iter().any(|a| a == "--json");
    let scope = args[1..].iter().find(|a| !a.starts_with("--")).map(String::as_str).unwrap_or("");
    let ini = Ini::load(&p.dir.join("settings.ini"));
    let show = |content: &str| {
        if raw || content.ends_with('\n') || content.is_empty() {
            print!("{content}");
        } else {
            println!("{content}");
        }
    };
    match run(p, &ini, scope, raw) {
        Ok(d) => {
            show(&d.content);
            0
        }
        Err(e) => {
            eprintln!("ERROR: {}", e.message());
            if let Some(c) = e.content() {
                show(c);
            }
            1
        }
    }
}

/// diagnostic.go::RunProbe (:107-129): the core's stdout, and its error: `exit status N`, with the
/// trimmed stderr after `: ` when there is one; a core that is not there fails before the run.
fn run_probe(p: &Paths, opts: &ProbeOptions) -> Result<(String, Option<String>), DiagError> {
    let bin = p.bin("concord");
    if !bin.is_file() {
        // exec's error for a path that is not there (diagnostic.go:118-127, Go's os/exec text)
        return Ok((String::new(), Some(format!("fork/exec {}: no such file or directory", bin.display()))));
    }
    let mut c = p.core_cmd("");
    c.args(opts.args());
    let o = crate::util::run_limited(c, None, Duration::from_secs(20));
    if o.timed_out {
        // contract/result.go:40-41: a run past its deadline is api.timeout "操作超时"
        return Err(DiagError::Aborted("操作超时".into()));
    }
    let err = (o.code != 0).then(|| {
        let e = o.stderr.trim();
        if e.is_empty() {
            format!("exit status {}", o.code)
        } else {
            format!("exit status {}: {e}", o.code)
        }
    });
    Ok((o.stdout, err))
}

/// host/ebpf.go::ProbeEBPF (:11-57) over the current settings (`requested`: see
/// options_from_settings)
pub fn run(p: &Paths, ini: &Ini, requested: &str, raw: bool) -> Result<ProbeData, DiagError> {
    let opts = options_from_settings(ini, requested).map_err(DiagError::StatusFailed)?;
    let (output, probe_err) = run_probe(p, &opts)?;
    let report = match parse_probe_report(&output) {
        Ok(r) => r,
        Err(message) => {
            let content = if raw {
                output
            } else if let Some(e) = &probe_err {
                format!("{COMMAND_FAILED}{e}")
            } else {
                UNREADABLE.to_string()
            };
            return Err(DiagError::Invalid { message, raw, content });
        }
    };
    // the readable text and the verdict are concordd's reading of the report (ebpfview.rs:
    // 可用 / 可用但有注意事项 / 无法确认 / 不可用, the checks concordd settles, Chinese findings, fake IPv6);
    // the core's report itself is answered unchanged with `raw`
    let facts = if crate::ebpfview::needs_facts(&report, ini) {
        crate::ebpfview::HostFacts::read()
    } else {
        crate::ebpfview::HostFacts::default()
    };
    let mut shown_args = opts.args();
    shown_args.pop(); // --json
    let core_cmd = format!("{} {}", p.bin("concord").display(), shown_args.join(" "));
    let fake6 = crate::ebpfview::fake6_view(ini);
    let v = crate::ebpfview::view(&report, probe_err.as_deref(), &facts, fake6.as_ref(), &core_cmd);
    let content = if raw {
        output.clone()
    } else {
        // the core's effective IPv6 (gen.rs / settings::core_ipv6), what override/options says aside
        let opt = crate::util::read_text(&p.ovr.join("options"))
            .and_then(|t| crate::util::kv_get(&t, "IPV6"))
            .unwrap_or_default();
        crate::ebpfview::with_core_ipv6(&v.text, &opt, ini)
    };
    let mut mode = requested.trim().to_ascii_lowercase();
    if mode.is_empty() {
        mode = "configured".into();
    }
    let passed = v.passed;
    let data = ProbeData { mode, raw, content, report, report_json: output };
    if passed {
        Ok(data)
    } else {
        Err(DiagError::Unsupported(data))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const OK: &str = r#"{"platform":"android","kernel_release":"5.10","architecture":"arm64","mode":"local",
      "local_data_plane":"socket_assign","network":["tcp","udp"],"ipv6":true,"preflight":true,
      "findings":[{"status":"PASS","scope":"common","importance":"required","feature":"bpf"},
                  {"status":"WARN","reason":"unsupported","scope":"tc","importance":"performance","feature":"tcx","detail":"d"}],
      "summary":{"pass":1,"warn":1},"result":"preflight_passed"}"#;

    /// concordd's reading of the report (ebpfview.rs): core-ebpf-config parses, concordd words it
    fn text(r: &ProbeReport, err: Option<&str>) -> String {
        crate::ebpfview::view(r, err, &crate::ebpfview::HostFacts::default(), None, "concord").text
    }

    #[test]
    fn ebpf_diag_parse_and_format() {
        let r = parse_probe_report(OK).unwrap();
        let t = text(&r, None);
        assert!(t.starts_with("结论: 可用但有注意事项（1 项警告）"), "{t}");
        assert!(t.contains("检测范围: 本机应用流量") && t.contains("本机接管方式: 套接字分配"), "{t}");
        assert!(t.contains("网络协议: TCP/UDP") && t.contains("警告 · 网卡接管（TC） · 可选性能优化\ntcx"), "{t}");
        assert!(t.contains("内核不支持所需能力") && t.ends_with("在服务启动时验证。"), "{t}");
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
        // a required check the core could not decide: 无法确认 (not a pass, NetProxy
        // host/ebpf.go:53-55), never 「尚不能判断」 and never 可用 (review diag-1/2)
        let r =
            parse_probe_report(&OK.replace(r#""summary":{"pass":1,"warn":1}"#, r#""summary":{"required_unknowns":1}"#))
                .unwrap();
        let t = text(&r, Some("e"));
        assert!(t.starts_with("结论: 无法确认：1 项必要检查查不出"), "{t}");
        assert!(!t.contains("尚不能判断") && !t.lines().next().unwrap().contains("可用"), "{t}");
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
    }

    /// A data directory whose bin/concord prints `stdout`, then `stderr` on its stderr, and exits
    /// with `code` (the core the preflight runs, as NetProxy's inbound/testdata/fake-package
    /// `probe` mode, main.go:40-56); one directory per call.
    pub(crate) fn stub_core(stdout: &str, stderr: &str, code: i32) -> Paths {
        use std::os::unix::fs::PermissionsExt;
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("concordd-ebpfdiag-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("out"), stdout).unwrap();
        std::fs::write(d.join("err"), stderr).unwrap();
        let core = d.join("bin/concord");
        std::fs::write(
            &core,
            format!(
                "#!/bin/sh\ncat '{}'\ncat '{}' >&2\nexit {code}\n",
                d.join("out").display(),
                d.join("err").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o755)).unwrap();
        Paths { dir: d.clone(), run: d.join("run"), ..Paths::from_env() }
    }
    fn stub_paths(stdout: &str, code: i32) -> Paths {
        stub_core(stdout, "", code)
    }

    // Q-H: NetProxy host/ebpf.go:43-46 `content := probeOutput` — the raw answer is the core's
    // stdout byte for byte (whitespace, newlines, unknown fields), not a re-encoding of it
    #[test]
    fn ebpf_diag_raw_keeps_the_core_report() {
        let raw = format!("\n{}\n", OK.replace(r#""platform""#, r#""extra":{"b":[1,2]},"platform""#));
        assert!(parse_probe_report(&raw).is_ok());
        let p = stub_paths(&raw, 0);
        let d = run(&p, &Ini::default(), "", true).unwrap();
        assert_eq!((d.content.as_str(), d.report_json.as_str(), d.raw), (raw.as_str(), raw.as_str(), true));
    }

    // Q-H: NetProxy host/ebpf.go:28-41 — a report that does not parse is ebpf.status_invalid with
    // the parse error as the message; data.content is the core's output with `raw`, else the
    // fixed hint (with the command's error when it failed, :31-33)
    #[test]
    fn ebpf_diag_invalid_report_carries_content() {
        let p = stub_paths("not json\n", 0);
        let message = parse_probe_report("not json\n").unwrap_err();
        assert_eq!(
            run(&p, &Ini::default(), "", true),
            Err(DiagError::Invalid { message: message.clone(), raw: true, content: "not json\n".into() })
        );
        assert_eq!(
            run(&p, &Ini::default(), "", false),
            Err(DiagError::Invalid { message, raw: false, content: UNREADABLE.into() })
        );
    }

    // ---- NetProxy src/netproxyd/internal/host/ebpf_test.go (dfa0788) TestProbeEBPFReport :44-58,
    // one test per case; assertions :71-114. The report is the fixture's (:64), marshalled as
    // Go's json writes it (omitempty fields left out).
    pub(crate) fn go_report(result: &str) -> String {
        format!(
            r#"{{"platform":"","kernel_release":"","architecture":"","mode":"local","local_data_plane":"cgroup","network":["tcp","udp"],"ipv6":false,"findings":[],"preflight":true,"exact_object_load":true,"summary":{{"pass":0,"warn":0,"fail":0,"unknown":0,"required_failures":0,"required_unknowns":0}},"result":"{result}"}}"#
        )
    }

    /// :59-114 for one case: `backend` is the saved data plane (the diagnosis does not depend on
    /// it), `code` "" = a passed answer
    fn probe_case(backend: &str, result: &str, code: &str, raw: bool, fail: bool) {
        let payload = go_report(result);
        let p = stub_core(&payload, if fail { "capability probe failed\n" } else { "" }, if fail { 1 } else { 0 });
        let settings = format!("DATAPLANE={backend}\n");
        std::fs::write(p.dir.join("settings.ini"), &settings).unwrap();
        let ini = Ini::load(&p.dir.join("settings.ini"));
        let got = run(&p, &ini, "configured", raw);
        // :72-75 the fake core's stderr line after Go's exec error
        let probe_err = fail.then_some("exit status 1: capability probe failed");
        if code.is_empty() || code == "ebpf.unsupported" {
            let data = match got {
                Ok(d) if code.is_empty() => d,
                Err(DiagError::Unsupported(d)) if !code.is_empty() => {
                    // :94-96
                    assert_eq!(DiagError::Unsupported(d.clone()).message(), "eBPF 能力检查未通过");
                    d
                }
                other => panic!("{code}: {other:?}"),
            };
            // :100-107
            let report = parse_probe_report(&payload).unwrap();
            let content = if raw {
                payload.clone()
            } else {
                crate::ebpfview::with_core_ipv6(&text(&report, probe_err), "", &ini)
            };
            assert_eq!(
                data,
                ProbeData { mode: "configured".into(), raw, content, report, report_json: payload.clone() }
            );
        } else {
            // :82-93
            let e = got.expect_err("a structured error");
            assert_eq!(e.code(), code, "{e:?}");
            let parse_err = parse_probe_report(&payload).unwrap_err();
            let content = if raw {
                payload.clone()
            } else if let Some(pe) = probe_err {
                format!("{COMMAND_FAILED}{pe}")
            } else {
                UNREADABLE.to_string()
            };
            assert_eq!(e, DiagError::Invalid { message: parse_err, raw, content });
        }
        // :109-114 the saved settings are untouched and no runtime directory is made
        assert_eq!(std::fs::read_to_string(p.dir.join("settings.ini")).unwrap(), settings);
        assert!(!p.run.exists(), "the diagnosis made the runtime directory");
    }

    #[test]
    fn probe_report_passed() {
        probe_case("ebpf", "preflight_passed", "", false, false); // :48
    }
    #[test]
    fn probe_report_tun() {
        probe_case("tun", "preflight_passed", "", false, false); // :49
    }
    #[test]
    fn probe_report_raw() {
        probe_case("tun", "preflight_passed", "", true, false); // :50
    }
    #[test]
    fn probe_report_unsupported() {
        probe_case("ebpf", "unsupported", "ebpf.unsupported", false, true); // :51
    }
    /// :52: an inconclusive report is ebpf.unsupported (host/ebpf.go:53-55), as NetProxy; the
    /// text says 无法确认 and which required check is open (review diag-1).
    #[test]
    fn probe_report_inconclusive() {
        probe_case("tun", "inconclusive", "ebpf.unsupported", false, false);
    }
    #[test]
    fn probe_report_nonzero() {
        probe_case("ebpf", "preflight_passed", "ebpf.unsupported", false, true);
        // :53
    }
    #[test]
    fn probe_report_unsupported_raw() {
        probe_case("ebpf", "unsupported", "ebpf.unsupported", true, true); // :54
    }
    #[test]
    fn probe_report_invalid() {
        probe_case("tun", "supported", "ebpf.status_invalid", false, false); // :55
    }
    #[test]
    fn probe_report_invalid_nonzero() {
        probe_case("tun", "supported", "ebpf.status_invalid", false, true); // :56
    }
    #[test]
    fn probe_report_invalid_raw() {
        probe_case("ebpf", "supported", "ebpf.status_invalid", true, true); // :57
    }

    // TestProbeEBPFErrorsAndCancellation :157-174: a bad scope is ebpf.status_failed with no data;
    // a core that cannot run is ebpf.status_invalid ("no report"), content the command hint with
    // its error, or "" with `raw`. (:175-204, cancellation and the inbound config's load errors,
    // have no concordd counterpart: settings.ini always loads, the run has a time limit.)
    #[test]
    fn probe_errors_scope_and_missing_core() {
        let p = stub_paths("", 0);
        assert_eq!(
            run(&p, &Ini::default(), "invalid", false),
            Err(DiagError::StatusFailed("eBPF 检查范围无效: invalid".into()))
        );
        std::fs::remove_file(p.bin("concord")).unwrap();
        for raw in [false, true] {
            let content = if raw {
                String::new()
            } else {
                format!("{COMMAND_FAILED}fork/exec {}: no such file or directory", p.bin("concord").display())
            };
            assert_eq!(
                run(&p, &Ini::default(), "configured", raw),
                Err(DiagError::Invalid { message: parse_probe_report("").unwrap_err(), raw, content })
            );
        }
    }

    /// The panel text for the report the test stub core answers with, in full.
    #[test]
    fn ebpf_diag_text_unchanged_for_the_stub_report() {
        let t = text(&parse_probe_report(OK).unwrap(), None);
        let want = "结论: 可用但有注意事项（1 项警告）\n检测范围: 本机应用流量\n内核版本: 5.10\n设备架构: arm64\n本机接管方式: 套接字分配\n网络协议: TCP/UDP\nIPv6: 检测\n\n检查统计: 通过 1 项，警告 1 项，失败 0 项，未确认 0 项，需启动验证 0 项，说明 0 项\n必要检查: 共 1 项，通过 1，失败 0，未确认 0，需启动验证 0\n\n警告 · 网卡接管（TC） · 可选性能优化\ntcx\n内核不支持所需能力，请核对内核配置或更换支持的内核。\n核心原文：d\n\n已通过的必要检查（1 项）: bpf\n\n本次已实测内核能力（最小程序加载、套接字选项、内核配置与权限），完整程序加载、实际挂载与网络接管在服务启动时验证。";
        assert_eq!(t, want);
    }
}
