//! `concord tools ebpf …`: the preflight and maintenance subcommands of the eBPF listener.
//!
//! Ported from reF1nd/sing-box @ 8fcc403 `cmd/sing-box/cmd_tools_ebpf.go` (commandEBPF,
//! commandEBPFStatus, commandEBPFCleanupTC, commandEBPFReclaim, their flags, runEBPFStatus,
//! runEBPFCleanupTC, runEBPFReclaim). The core binary reaches it through `concord tools <name>`
//! (native/core-patches next/0005); the `ToolCommand` named `ebpf` hands the arguments after the
//! name to [`run_ebpf_tool`]. Every system access goes through [`EbpfTools`].
//!
//! Command line: the cobra / pflag rules the upstream command follows — `--flag value` and
//! `--flag=value`; a boolean flag takes its value only as `--flag=value`; `--network` is a string
//! slice (comma separated, repeatable, the first use replaces the default); `--` ends the flags;
//! `-h` / `--help` prints the help and exits 0; positional arguments are refused (`cobra.NoArgs`).
//! Exit code: 0 on success, 1 on any error (upstream ends in `log.Fatal`), after the report of
//! `cleanup-tc` / `reclaim` is printed. Errors go to stderr as `[ERROR] <upstream text>` (the core
//! binary's own spelling); argument errors are followed by the usage.

use crate::kernel_probe::{
    write_kernel_probe_report, write_kernel_probe_report_json, KernelProbeOptions, KernelProbeReport,
};
use crate::tc_cleanup::{tc_cleanup_report_error, TcCleanupReport};
use serde::Serialize;
use std::io::Write;

/// The name the tool is registered under (`concord tools ebpf`).
pub const TOOL_NAME: &str = "ebpf";

const COMMAND_PATH: &str = "concord tools ebpf";

/// What the subcommands do to the system. The real implementation lives with the loader.
pub trait EbpfTools {
    /// sing-ebpf `ProbeKernel` with the real prober.
    fn probe_kernel(&mut self, options: &KernelProbeOptions) -> Result<KernelProbeReport, String>;
    /// sing-ebpf `DetectCgroup2Root`
    fn detect_cgroup2_root(&mut self) -> Result<String, String>;
    /// sing-ebpf `ReclaimCgroup`
    fn reclaim_cgroup(&mut self, cgroup_path: &str) -> Result<(), String>;
    /// sing-ebpf `ReclaimRedirectRoutes`
    fn reclaim_redirect_routes(&mut self) -> Result<(), String>;
    /// sing-ebpf `runtime.ReclaimSharedRewriteLocalnet`
    fn reclaim_shared_rewrite_localnet(&mut self) -> Result<(), String>;
    /// sing-ebpf `runtime.CleanupStaleTCFilters` (crate::tc_cleanup::cleanup_stale_tc_filters).
    fn cleanup_stale_tc_filters(&mut self, interface_name: &str, apply: bool) -> Result<TcCleanupReport, String>;
}

// ---------------------------------------------------------------------------------------------
// Flags (pflag semantics)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    String,
    Bool,
    StringSlice,
}

struct FlagSpec {
    name: &'static str,
    kind: Kind,
    /// Default as cobra prints it; None prints nothing.
    default: Option<&'static str>,
    value_name: &'static str,
    usage: &'static str,
}

const STATUS_FLAGS: &[FlagSpec] = &[
    FlagSpec {
        name: "mode",
        kind: Kind::String,
        default: Some("all"),
        value_name: "string",
        usage: "Data path to inspect: all, local, or shared",
    },
    FlagSpec {
        name: "local-data-plane",
        kind: Kind::String,
        default: None,
        value_name: "string",
        usage: "Local data plane: socket_assign or cgroup (empty uses --mode)",
    },
    FlagSpec {
        name: "shared-data-plane",
        kind: Kind::String,
        default: None,
        value_name: "string",
        usage: "Shared data plane: socket_assign or packet_rewrite (empty uses --mode)",
    },
    FlagSpec {
        name: "network",
        kind: Kind::StringSlice,
        default: Some("[tcp,udp]"),
        value_name: "strings",
        usage: "Protocols to inspect: tcp, udp, or tcp,udp",
    },
    FlagSpec {
        name: "interface",
        kind: Kind::String,
        default: None,
        value_name: "string",
        usage: "Configured shared interface",
    },
    FlagSpec {
        name: "local-interface",
        kind: Kind::String,
        default: None,
        value_name: "string",
        usage: "Interface to inspect for local TC (read-only)",
    },
    FlagSpec {
        name: "cgroup-path",
        kind: Kind::String,
        default: None,
        value_name: "string",
        usage: "Cgroup v2 path to inspect for local cgroup (empty uses the current process cgroup)",
    },
    FlagSpec {
        name: "ipv6",
        kind: Kind::Bool,
        default: Some("true"),
        value_name: "",
        usage: "Inspect IPv6 support for the selected data path",
    },
    FlagSpec { name: "json", kind: Kind::Bool, default: None, value_name: "", usage: "Write the report as JSON" },
    FlagSpec {
        name: "fakeip-icmp",
        kind: Kind::Bool,
        default: None,
        value_name: "",
        usage: "Also inspect fakeip_icmp=reply support",
    },
    FlagSpec {
        name: "process-tracking",
        kind: Kind::Bool,
        default: None,
        value_name: "",
        usage: "Also inspect optional process tracking support",
    },
];

const CLEANUP_TC_FLAGS: &[FlagSpec] = &[
    FlagSpec {
        name: "interface",
        kind: Kind::String,
        default: None,
        value_name: "string",
        usage: "Interface to inspect (required)",
    },
    FlagSpec {
        name: "apply",
        kind: Kind::Bool,
        default: None,
        value_name: "",
        usage: "Delete exact stale sing-ebpf TC filters (default: preview only)",
    },
];

const RECLAIM_FLAGS: &[FlagSpec] = &[FlagSpec {
    name: "cgroup-path",
    kind: Kind::String,
    default: None,
    value_name: "string",
    usage: "Cgroup v2 path to reclaim (default: visible cgroup v2 root)",
}];

struct Subcommand {
    name: &'static str,
    short: &'static str,
    long: &'static str,
    flags: &'static [FlagSpec],
    required: &'static [&'static str],
}

const SUBCOMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "cleanup-tc",
        short: "Inspect or remove stale sing-ebpf TC filters on an interface",
        long: "Inspect classic ingress and egress TC filters on one interface. The default is a preview; --apply removes only exact stale sing-ebpf filter identities. Busy instance slots, unknown filters, clsact qdiscs, and TCX links are not removed.",
        flags: CLEANUP_TC_FLAGS,
        required: &["interface"],
    },
    Subcommand {
        name: "reclaim",
        short: "Reclaim stale eBPF state left by an exited instance",
        long: "Reclaim stale cgroup attachments, redirect routes, and route_localnet settings. The default cgroup is the visible cgroup v2 root; active instance slots are preserved.",
        flags: RECLAIM_FLAGS,
        required: &[],
    },
    Subcommand { name: "status", short: "Inspect eBPF inbound kernel support", long: "", flags: STATUS_FLAGS, required: &[] },
];

/// Parsed flag values of one subcommand.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Values {
    set: Vec<(&'static str, Value)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    String(String),
    Bool(bool),
    Strings(Vec<String>),
}

impl Values {
    fn get(&self, name: &str) -> Option<&Value> {
        self.set.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }
    fn string(&self, name: &str, default: &str) -> String {
        match self.get(name) {
            Some(Value::String(s)) => s.clone(),
            _ => default.to_string(),
        }
    }
    fn bool(&self, name: &str, default: bool) -> bool {
        match self.get(name) {
            Some(Value::Bool(b)) => *b,
            _ => default,
        }
    }
    fn strings(&self, name: &str, default: &[&str]) -> Vec<String> {
        match self.get(name) {
            Some(Value::Strings(v)) => v.clone(),
            _ => default.iter().map(|s| s.to_string()).collect(),
        }
    }
}

enum Parsed {
    Help,
    Run(Values),
}

/// Go `strconv.ParseBool`
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// pflag `readAsCSV` (no quoting needed for the values this command takes).
fn read_as_csv(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split(',').map(str::to_string).collect()
}

fn parse_flags(sub: &Subcommand, args: &[String]) -> Result<Parsed, String> {
    let mut values = Values::default();
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        if arg == "--" {
            positional.extend(args[i..].iter().map(String::as_str));
            break;
        }
        if let Some(body) = arg.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (body, None),
            };
            if name == "help" {
                return Ok(Parsed::Help);
            }
            let Some(spec) = sub.flags.iter().find(|f| f.name == name) else {
                return Err(format!("unknown flag: --{name}"));
            };
            let value = match spec.kind {
                Kind::Bool => {
                    let raw = inline.unwrap_or("true");
                    Value::Bool(parse_bool(raw).ok_or_else(|| {
                        format!("invalid argument {raw:?} for \"--{name}\" flag: strconv.ParseBool: parsing {raw:?}: invalid syntax")
                    })?)
                }
                Kind::String | Kind::StringSlice => {
                    let raw = match inline {
                        Some(v) => v.to_string(),
                        None if i < args.len() => {
                            i += 1;
                            args[i - 1].clone()
                        }
                        None => return Err(format!("flag needs an argument: --{name}")),
                    };
                    if spec.kind == Kind::String {
                        Value::String(raw)
                    } else {
                        let mut list = match values.get(name) {
                            Some(Value::Strings(prev)) => prev.clone(),
                            _ => Vec::new(),
                        };
                        list.extend(read_as_csv(&raw));
                        Value::Strings(list)
                    }
                }
            };
            values.set.retain(|(n, _)| *n != spec.name);
            values.set.push((spec.name, value));
            continue;
        }
        if let Some(short) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
            let c = short.chars().next().unwrap_or('-');
            if c == 'h' {
                return Ok(Parsed::Help);
            }
            return Err(format!("unknown shorthand flag: '{c}' in {arg}"));
        }
        positional.push(arg);
    }
    if let Some(first) = positional.first() {
        return Err(format!("unknown command {first:?} for \"{COMMAND_PATH} {}\"", sub.name));
    }
    let missing: Vec<String> =
        sub.required.iter().filter(|r| values.get(r).is_none()).map(|r| format!("\"{r}\"")).collect();
    if !missing.is_empty() {
        return Err(format!("required flag(s) {} not set", missing.join(", ")));
    }
    Ok(Parsed::Run(values))
}

// ---------------------------------------------------------------------------------------------
// Help (cobra's default template)
// ---------------------------------------------------------------------------------------------

fn flag_usages(flags: &[FlagSpec], help_for: &str) -> String {
    let mut lines: Vec<(String, String)> = flags
        .iter()
        .map(|f| {
            let left = if f.value_name.is_empty() {
                format!("      --{}", f.name)
            } else {
                format!("      --{} {}", f.name, f.value_name)
            };
            let right = match (f.default, f.kind) {
                (Some(d), Kind::String) => format!("{} (default \"{d}\")", f.usage),
                (Some(d), _) => format!("{} (default {d})", f.usage),
                (None, _) => f.usage.to_string(),
            };
            (left, right)
        })
        .collect();
    lines.push(("  -h, --help".to_string(), format!("help for {help_for}")));
    lines.sort_by(|a, b| a.0.trim_start().trim_start_matches("-h, ").cmp(b.0.trim_start().trim_start_matches("-h, ")));
    let width = lines.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    let mut out = String::new();
    for (left, right) in lines {
        out.push_str(&format!("{left:<width$}   {right}\n"));
    }
    out
}

fn subcommand_usage(sub: &Subcommand) -> String {
    format!("Usage:\n  {COMMAND_PATH} {} [flags]\n\nFlags:\n{}", sub.name, flag_usages(sub.flags, sub.name))
}

fn subcommand_help(sub: &Subcommand) -> String {
    let about = if sub.long.is_empty() { sub.short } else { sub.long };
    format!("{about}\n\n{}", subcommand_usage(sub))
}

fn ebpf_help() -> String {
    let mut out = String::from("eBPF diagnostics\n\nUsage:\n  concord tools ebpf [command]\n\nAvailable Commands:\n");
    let width = SUBCOMMANDS.iter().map(|s| s.name.len()).max().unwrap_or(0);
    for sub in SUBCOMMANDS {
        out.push_str(&format!("  {:<width$}  {}\n", sub.name, sub.short));
    }
    out.push_str(&format!("\nFlags:\n  -h, --help   help for ebpf\n\nUse \"{COMMAND_PATH} [command] --help\" for more information about a command.\n"));
    out
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

/// cmd_tools_ebpf.go::runEBPFStatus — the options the flags select.
fn status_options(v: &Values) -> KernelProbeOptions {
    let interface = v.string("interface", "");
    KernelProbeOptions {
        mode: Some(v.string("mode", "all")),
        local_data_plane: v.string("local-data-plane", ""),
        shared_data_plane: v.string("shared-data-plane", ""),
        network: v.strings("network", &["tcp", "udp"]),
        interface_names: if interface.is_empty() { Vec::new() } else { vec![interface] },
        local_interface: v.string("local-interface", ""),
        cgroup_path: v.string("cgroup-path", ""),
        enable_ipv6: v.bool("ipv6", true),
        icmp_echo_reply: v.bool("fakeip-icmp", false),
        need_process_tracking: v.bool("process-tracking", false),
        verify_object_load: true,
        need_lpm_policy: false,
    }
}

/// cmd_tools_ebpf.go::runEBPFStatus
fn run_status(v: &Values, tools: &mut dyn EbpfTools, stdout: &mut dyn Write) -> Result<(), String> {
    let report = tools.probe_kernel(&status_options(v))?;
    let text = if v.bool("json", false) {
        write_kernel_probe_report_json(&report)
    } else {
        write_kernel_probe_report(&report)
    };
    stdout.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    let issues = report.required_issues();
    if issues > 0 {
        return Err(format!(
            "eBPF kernel capability probe found {issues} required issue(s): {}",
            report.required_error().unwrap_or_default()
        ));
    }
    Ok(())
}

/// cmd_tools_ebpf.go::runEBPFReclaim's result
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReclaimReport {
    pub cgroup_path: String,
    pub cgroup_reclaimed: bool,
    #[serde(rename = "redirect_routes_reclaimed")]
    pub routes_reclaimed: bool,
    #[serde(rename = "shared_route_localnet_cleared")]
    pub localnet_cleared: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cgroup_error: String,
    #[serde(rename = "redirect_routes_error", skip_serializing_if = "String::is_empty")]
    pub routes_error: String,
    #[serde(rename = "shared_route_localnet_error", skip_serializing_if = "String::is_empty")]
    pub localnet_error: String,
}

/// Go `json.Encoder` with `SetIndent("", "  ")`: two-space indent, trailing newline.
fn encode_indented<T: Serialize>(value: &T) -> String {
    let mut s = serde_json::to_string_pretty(value).unwrap_or_default();
    s.push('\n');
    s
}

/// cmd_tools_ebpf.go::runEBPFReclaim
fn run_reclaim(v: &Values, tools: &mut dyn EbpfTools, stdout: &mut dyn Write) -> Result<(), String> {
    let mut cgroup_path = v.string("cgroup-path", "");
    if cgroup_path.is_empty() {
        cgroup_path = tools.detect_cgroup2_root()?;
    }
    let mut report = ReclaimReport { cgroup_path: cgroup_path.clone(), ..Default::default() };
    let mut errs = Vec::new();
    match tools.reclaim_cgroup(&cgroup_path) {
        Err(e) => {
            errs.push(format!("reclaim cgroup eBPF attachments: {e}"));
            report.cgroup_error = e;
        }
        Ok(()) => report.cgroup_reclaimed = true,
    }
    match tools.reclaim_redirect_routes() {
        Err(e) => {
            errs.push(format!("reclaim eBPF redirect routes: {e}"));
            report.routes_error = e;
        }
        Ok(()) => report.routes_reclaimed = true,
    }
    match tools.reclaim_shared_rewrite_localnet() {
        Err(e) => {
            errs.push(format!("reclaim shared eBPF route_localnet state: {e}"));
            report.localnet_error = e;
        }
        Ok(()) => report.localnet_cleared = true,
    }
    stdout.write_all(encode_indented(&report).as_bytes()).map_err(|e| e.to_string())?;
    if errs.is_empty() {
        Ok(())
    } else {
        // errors.Join
        Err(errs.join("\n"))
    }
}

/// cmd_tools_ebpf.go::runEBPFCleanupTC
fn run_cleanup_tc(v: &Values, tools: &mut dyn EbpfTools, stdout: &mut dyn Write) -> Result<(), String> {
    let report = tools.cleanup_stale_tc_filters(&v.string("interface", ""), v.bool("apply", false))?;
    stdout.write_all(encode_indented(&report).as_bytes()).map_err(|e| e.to_string())?;
    match tc_cleanup_report_error(&report) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// `concord tools ebpf <args>`: runs the subcommand and returns the exit code.
pub fn run_ebpf_tool(
    args: &[String],
    tools: &mut dyn EbpfTools,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let Some(first) = args.first() else {
        let _ = stdout.write_all(ebpf_help().as_bytes());
        return 0;
    };
    if matches!(first.as_str(), "-h" | "--help" | "help") {
        let _ = stdout.write_all(ebpf_help().as_bytes());
        return 0;
    }
    let Some(sub) = SUBCOMMANDS.iter().find(|s| s.name == first.as_str()) else {
        let err = if first.starts_with('-') {
            format!("unknown flag: {first}")
        } else {
            format!("unknown command {first:?} for \"{COMMAND_PATH}\"")
        };
        let _ = write!(stderr, "[ERROR] {err}\nRun '{COMMAND_PATH} --help' for usage.\n");
        return 1;
    };
    let values = match parse_flags(sub, &args[1..]) {
        Ok(Parsed::Help) => {
            let _ = stdout.write_all(subcommand_help(sub).as_bytes());
            return 0;
        }
        Ok(Parsed::Run(values)) => values,
        Err(err) => {
            let _ = write!(stderr, "[ERROR] {err}\n{}", subcommand_usage(sub));
            return 1;
        }
    };
    let result = match sub.name {
        "status" => run_status(&values, tools, stdout),
        "reclaim" => run_reclaim(&values, tools, stdout),
        _ => run_cleanup_tc(&values, tools, stdout),
    };
    let _ = stdout.flush();
    match result {
        Ok(()) => 0,
        Err(err) => {
            let _ = writeln!(stderr, "[ERROR] {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_probe::{KernelProbeImportance, KernelProbeMode, KernelProbeStatus};
    use crate::tc_cleanup::{TcCleanupFilterResult, TcCleanupSlotResult};

    #[derive(Default)]
    struct Fake {
        probed: Vec<KernelProbeOptions>,
        report: KernelProbeReport,
        probe_err: Option<String>,
        root: Option<String>,
        reclaimed: Vec<String>,
        cgroup_err: Option<String>,
        routes_err: Option<String>,
        localnet_err: Option<String>,
        cleanup: Vec<(String, bool)>,
        cleanup_report: Option<TcCleanupReport>,
    }

    impl EbpfTools for Fake {
        fn probe_kernel(&mut self, options: &KernelProbeOptions) -> Result<KernelProbeReport, String> {
            self.probed.push(options.clone());
            match &self.probe_err {
                Some(e) => Err(e.clone()),
                None => Ok(self.report.clone()),
            }
        }
        fn detect_cgroup2_root(&mut self) -> Result<String, String> {
            self.root.clone().ok_or_else(|| "cgroup v2 is not mounted".to_string())
        }
        fn reclaim_cgroup(&mut self, path: &str) -> Result<(), String> {
            self.reclaimed.push(path.to_string());
            self.cgroup_err.clone().map_or(Ok(()), Err)
        }
        fn reclaim_redirect_routes(&mut self) -> Result<(), String> {
            self.routes_err.clone().map_or(Ok(()), Err)
        }
        fn reclaim_shared_rewrite_localnet(&mut self) -> Result<(), String> {
            self.localnet_err.clone().map_or(Ok(()), Err)
        }
        fn cleanup_stale_tc_filters(&mut self, name: &str, apply: bool) -> Result<TcCleanupReport, String> {
            self.cleanup.push((name.to_string(), apply));
            self.cleanup_report.clone().ok_or_else(|| format!("find interface {name:?}: Link not found"))
        }
    }

    fn run(args: &[&str], tools: &mut Fake) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_ebpf_tool(&args, tools, &mut out, &mut err);
        (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    fn passing_report() -> KernelProbeReport {
        let mut r = KernelProbeReport {
            platform: "Android".into(),
            kernel_release: "5.10.0".into(),
            architecture: "arm64".into(),
            mode: KernelProbeMode::Local,
            network: vec!["tcp".into(), "udp".into()],
            ipv6: true,
            exact_object_load: true,
            ..Default::default()
        };
        r.add(KernelProbeStatus::Pass, "common", KernelProbeImportance::Required, "bpf syscall", "ok");
        r
    }

    #[test]
    fn status_defaults_match_upstream_flags() {
        let mut t = Fake { report: passing_report(), ..Default::default() };
        let (code, out, err) = run(&["status"], &mut t);
        assert_eq!((code, err.as_str()), (0, ""));
        assert!(out.starts_with("sing-ebpf kernel capability preflight\n"));
        assert_eq!(
            t.probed[0],
            KernelProbeOptions {
                mode: Some("all".into()),
                network: vec!["tcp".into(), "udp".into()],
                enable_ipv6: true,
                verify_object_load: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn status_flags_as_netproxy_passes_them() {
        // NetProxy diagnostic.go::ProbeOptions.Args with every option set
        let mut t = Fake { report: passing_report(), ..Default::default() };
        let (code, out, _) = run(
            &[
                "status",
                "--mode",
                "all",
                "--local-data-plane",
                "cgroup",
                "--cgroup-path",
                "/sys/fs/cgroup",
                "--shared-data-plane=packet_rewrite",
                "--interface",
                "wlan2",
                "--network",
                "tcp",
                "--ipv6=false",
                "--fakeip-icmp",
                "--process-tracking",
                "--local-interface",
                "rmnet0",
                "--json",
            ],
            &mut t,
        );
        assert_eq!(code, 0);
        assert!(out.starts_with("{\n  \"platform\": \"Android\""));
        assert!(out.ends_with("}\n"));
        let o = &t.probed[0];
        assert_eq!(o.mode.as_deref(), Some("all"));
        assert_eq!(o.local_data_plane, "cgroup");
        assert_eq!(o.shared_data_plane, "packet_rewrite");
        assert_eq!(o.cgroup_path, "/sys/fs/cgroup");
        assert_eq!(o.interface_names, vec!["wlan2".to_string()]);
        assert_eq!(o.local_interface, "rmnet0");
        assert_eq!(o.network, vec!["tcp".to_string()]);
        assert!(!o.enable_ipv6 && o.icmp_echo_reply && o.need_process_tracking && o.verify_object_load);
        // the JSON is what concordd's parser accepts
        let parsed = crate::diagnostic::parse_probe_report(
            &out.replace("\"mode\": \"local\",", "\"mode\": \"local\",\n  \"local_data_plane\": \"cgroup\","),
        );
        assert!(parsed.is_ok(), "{parsed:?}");
    }

    #[test]
    fn status_network_slice_semantics() {
        let mut t = Fake { report: passing_report(), ..Default::default() };
        run(&["status", "--network", "udp", "--network=tcp,udp"], &mut t);
        assert_eq!(t.probed[0].network, vec!["udp", "tcp", "udp"]);
        run(&["status", "--network="], &mut t);
        assert!(t.probed[1].network.is_empty());
    }

    #[test]
    fn status_required_issue_exits_1_after_the_report() {
        let mut report = passing_report();
        report.add(
            KernelProbeStatus::Fail,
            "local",
            KernelProbeImportance::Required,
            "cgroup hooks",
            "permission denied",
        );
        report.add(KernelProbeStatus::Unknown, "local", KernelProbeImportance::Required, "x", "y");
        let mut t = Fake { report, ..Default::default() };
        let (code, out, err) = run(&["status", "--json"], &mut t);
        assert_eq!(code, 1);
        assert!(out.contains("\"result\": \"unsupported\""));
        assert_eq!(
            err,
            "[ERROR] eBPF kernel capability probe found 2 required issue(s): eBPF capability FAIL: cgroup hooks (permission denied)\n"
        );
    }

    #[test]
    fn status_probe_error() {
        let mut t = Fake { probe_err: Some("invalid eBPF probe mode: both".into()), ..Default::default() };
        let (code, out, err) = run(&["status", "--mode", "both"], &mut t);
        assert_eq!((code, out.as_str()), (1, ""));
        assert_eq!(err, "[ERROR] invalid eBPF probe mode: both\n");
    }

    #[test]
    fn argument_errors() {
        let mut t = Fake::default();
        for (args, want) in [
            (&["status", "--bogus"][..], "unknown flag: --bogus"),
            (&["status", "--mode"][..], "flag needs an argument: --mode"),
            (&["status", "--ipv6", "false"][..], "unknown command \"false\" for \"concord tools ebpf status\""),
            (
                &["status", "--json=maybe"][..],
                "invalid argument \"maybe\" for \"--json\" flag: strconv.ParseBool: parsing \"maybe\": invalid syntax",
            ),
            (&["status", "-mode"][..], "unknown shorthand flag: 'm' in -mode"),
            (&["cleanup-tc"][..], "required flag(s) \"interface\" not set"),
            (&["reclaim", "--", "x"][..], "unknown command \"x\" for \"concord tools ebpf reclaim\""),
        ] {
            let (code, out, err) = run(args, &mut t);
            assert_eq!(code, 1, "{args:?}");
            assert_eq!(out, "");
            assert!(err.starts_with(&format!("[ERROR] {want}\nUsage:\n  concord tools ebpf ")), "{args:?}: {err}");
        }
        assert!(t.probed.is_empty() && t.cleanup.is_empty() && t.reclaimed.is_empty());
        let (code, _, err) = run(&["probe"], &mut t);
        assert_eq!(code, 1);
        assert_eq!(err, "[ERROR] unknown command \"probe\" for \"concord tools ebpf\"\nRun 'concord tools ebpf --help' for usage.\n");
    }

    #[test]
    fn help_exits_0() {
        let mut t = Fake::default();
        let (code, out, _) = run(&[], &mut t);
        assert_eq!(code, 0);
        assert!(out.contains("  cleanup-tc  Inspect or remove stale sing-ebpf TC filters on an interface\n"));
        assert!(out.contains("  status      Inspect eBPF inbound kernel support\n"));
        let (code, out, _) = run(&["status", "-h"], &mut t);
        assert_eq!(code, 0);
        assert!(out.starts_with(
            "Inspect eBPF inbound kernel support\n\nUsage:\n  concord tools ebpf status [flags]\n\nFlags:\n"
        ));
        assert!(out.contains(
            "      --mode string                Data path to inspect: all, local, or shared (default \"all\")\n"
        ));
        assert!(out.contains(
            "      --network strings            Protocols to inspect: tcp, udp, or tcp,udp (default [tcp,udp])\n"
        ));
        assert!(out.contains(
            "      --ipv6                       Inspect IPv6 support for the selected data path (default true)\n"
        ));
        assert!(out.contains("  -h, --help                       help for status\n"));
        let (code, out, _) = run(&["cleanup-tc", "--help"], &mut t);
        assert_eq!(code, 0);
        assert!(out.starts_with("Inspect classic ingress and egress TC filters on one interface."));
        assert!(t.probed.is_empty());
    }

    #[test]
    fn reclaim_default_root_and_json() {
        let mut t = Fake { root: Some("/sys/fs/cgroup".into()), ..Default::default() };
        let (code, out, err) = run(&["reclaim"], &mut t);
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(t.reclaimed, vec!["/sys/fs/cgroup".to_string()]);
        assert_eq!(
            out,
            "{\n  \"cgroup_path\": \"/sys/fs/cgroup\",\n  \"cgroup_reclaimed\": true,\n  \"redirect_routes_reclaimed\": true,\n  \"shared_route_localnet_cleared\": true\n}\n"
        );
        let (code, _, _) = run(&["reclaim", "--cgroup-path", "/dev/cg2"], &mut t);
        assert_eq!(code, 0);
        assert_eq!(t.reclaimed[1], "/dev/cg2");
    }

    #[test]
    fn reclaim_joins_errors_after_the_report() {
        let mut t = Fake {
            root: Some("/sys/fs/cgroup".into()),
            cgroup_err: Some("detach: busy".into()),
            localnet_err: Some("write: read-only".into()),
            ..Default::default()
        };
        let (code, out, err) = run(&["reclaim"], &mut t);
        assert_eq!(code, 1);
        assert!(out.contains("\"cgroup_reclaimed\": false"));
        assert!(out.contains("\"redirect_routes_reclaimed\": true"));
        assert!(out.contains("\"cgroup_error\": \"detach: busy\""));
        assert!(out.contains("\"shared_route_localnet_error\": \"write: read-only\""));
        assert!(!out.contains("redirect_routes_error"));
        assert_eq!(
            err,
            "[ERROR] reclaim cgroup eBPF attachments: detach: busy\nreclaim shared eBPF route_localnet state: write: read-only\n"
        );

        let mut t = Fake::default();
        let (code, out, err) = run(&["reclaim"], &mut t);
        assert_eq!((code, out.as_str()), (1, ""));
        assert_eq!(err, "[ERROR] cgroup v2 is not mounted\n");
        assert!(t.reclaimed.is_empty());
    }

    #[test]
    fn cleanup_tc_preview_apply_and_errors() {
        let report = TcCleanupReport {
            interface: "wlan2".into(),
            interface_index: 9,
            apply: false,
            scope: "classic clsact BPF filters only; TCX links and clsact qdisc are not modified".into(),
            slots: vec![TcCleanupSlotResult { index: 0, status: "inspected".into(), error: String::new() }],
            findings: Vec::new(),
        };
        let mut t = Fake { cleanup_report: Some(report.clone()), ..Default::default() };
        let (code, out, _) = run(&["cleanup-tc", "--interface", "wlan2"], &mut t);
        assert_eq!(code, 0);
        assert!(out.starts_with("{\n  \"interface\": \"wlan2\",\n  \"interface_index\": 9,\n  \"apply\": false,"));
        let (code, _, _) = run(&["cleanup-tc", "--interface=wlan2", "--apply"], &mut t);
        assert_eq!(code, 0);
        assert_eq!(t.cleanup, vec![("wlan2".to_string(), false), ("wlan2".to_string(), true)]);

        let mut failing = report;
        failing.findings.push(TcCleanupFilterResult {
            slot: 0,
            status: "error".into(),
            reason: "list_filters".into(),
            error: "operation not permitted".into(),
            ..Default::default()
        });
        let mut t = Fake { cleanup_report: Some(failing), ..Default::default() };
        let (code, out, err) = run(&["cleanup-tc", "--interface", "wlan2"], &mut t);
        assert_eq!(code, 1);
        assert!(out.contains("\"reason\": \"list_filters\""));
        assert_eq!(err, "[ERROR] TC cleanup encountered an error (list_filters): operation not permitted\n");

        let mut t = Fake::default();
        let (code, out, err) = run(&["cleanup-tc", "--interface", "nope"], &mut t);
        assert_eq!((code, out.as_str()), (1, ""));
        assert_eq!(err, "[ERROR] find interface \"nope\": Link not found\n");
    }
}
