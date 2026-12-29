//! eBPF capability diagnosis: `concordd ebpf probe [--json]`, the panel's `a=ebpf_probe` and the
//! check `concordd service start` runs before it starts the core.
//!
//! The checks themselves are concord-core-ebpf's `Ebpf::probe` (the same code the core's data
//! plane and the old `kited probe` use): root, clsact on lo, the tc priority and steer mark being
//! free, and the raw kernel capabilities (a tc classifier, the direct tables' LPM tries for IPv4
//! and IPv6 inside an ARRAY_OF_MAPS, BTF, cgroup v2 with the socket hooks). concordd embeds no
//! eBPF object, so the data plane's own programs are loaded and verified by the core when it
//! starts; this is a preflight of the kernel's capabilities, not proof of steering.
//!
//! The answer (run/ebpf.probe.json, the API, `--json`):
//! `{tc, lpm_v4, lpm_v6, cgroup_sock, btf, kernel, ok, reasons[], plane, conclusion, warnings[],
//! items[], checks[], at}` — `reasons` names every missing required capability (and conflicts),
//! `checks` is the crate's raw list (fake6.rs reads its `dummy_link` from there).
//!
//! Required: root, tc (classifier + clsact), LPM v4 and v6 (both direct tables are in the
//! object, so the object does not load without either), no conflict; cgroup_sock only when
//! EBPF_LOCAL_PLANE=cgroup. Missing required capabilities stop `service start` with the reason in
//! service.log and run/last_error: nothing switches to another plane on its own (as NetProxy:
//! "能力不足不会自动切换").
use std::fs;
use std::io::Write;

use concord_core_ebpf::{Ebpf, ProbeCheck};

use crate::json::{compact, parse, pretty, Map, Value};
use crate::util::{now_secs, Paths};

/// What decides the required set besides the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Need {
    /// EBPF_LOCAL_PLANE=cgroup: the phone's own traffic through the cgroup socket hooks
    pub cgroup: bool,
}

/// One line of the diagnosis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub key: &'static str,
    pub title: &'static str,
    pub ok: bool,
    pub required: bool,
    pub detail: String,
    pub advice: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub kernel: String,
    pub tc: bool,
    pub lpm_v4: bool,
    pub lpm_v6: bool,
    pub cgroup_sock: bool,
    pub btf: bool,
    pub ok: bool,
    pub plane: &'static str,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub conclusion: String,
    pub items: Vec<Item>,
    pub checks: Vec<ProbeCheck>,
}

const ADV_ROOT: &str = "在 KernelSU / Magisk 里给模块 root 权限，并确认 SELinux 没有拒绝 bpf()。";
const ADV_TC: &str = "内核需要 CONFIG_BPF_SYSCALL、CONFIG_NET_CLS_BPF 和 CONFIG_NET_SCH_INGRESS（clsact）；Android GKI 5.10 及以上一般都有，否则需要换支持的内核。";
const ADV_LPM: &str = "数据面的直连表是放在 ARRAY_OF_MAPS 里的 LPM trie（BPF_F_NO_PREALLOC），内核太旧或裁掉了 map-in-map 时不能用；6.6.0–6.6.46 内核的 LPM 写入有已知问题，建议升级到 6.6.47 以上。";
const ADV_BTF: &str = "不影响当前数据面；内核打开 CONFIG_DEBUG_INFO_BTF 后可以消除这条提示。";
const ADV_CGROUP: &str = "需要 cgroup v2 和 CONFIG_CGROUP_BPF；不可用时把「本机接管方式」（EBPF_LOCAL_PLANE）改回 tc。";
const ADV_CONFLICT: &str = "关闭其他透明代理 / VPN 模块（它们占用了同一个 tc 优先级或 fwmark），或在 settings.ini 改 EBPF_TC_PRIO / EBPF_STEER_MARK。";

fn find<'a>(checks: &'a [ProbeCheck], name: &str) -> Option<&'a ProbeCheck> {
    checks.iter().find(|c| c.name == name)
}

fn status(checks: &[ProbeCheck], name: &str) -> (bool, String) {
    match find(checks, name) {
        Some(c) => (c.ok, c.detail.clone()),
        None => (false, "没有检查（需要 root）".into()),
    }
}

/// The diagnosis of the crate's checks: pure, so the tests can feed it any kernel.
pub fn report(checks: &[ProbeCheck], need: Need) -> Report {
    let kernel = find(checks, "kernel").map(|c| c.detail.clone()).unwrap_or_default();
    let mut items = Vec::new();
    let (root_ok, root_d) = status(checks, "root");
    items.push(Item {
        key: "root", title: "root 权限", ok: root_ok, required: true, detail: root_d, advice: ADV_ROOT
    });
    let (tp_ok, tp_d) = status(checks, "tc_prog");
    let (cl_ok, cl_d) = status(checks, "clsact_lo");
    let mut tc_d = vec![tp_d, format!("clsact：{cl_d}")];
    // an object the process embeds (the core's own probe) also decides tc
    let obj = find(checks, "bpf_load");
    if let Some(o) = obj {
        tc_d.push(format!("数据面程序：{}", o.detail));
    }
    let tc = tp_ok && cl_ok && obj.is_none_or(|o| o.ok);
    items.push(Item {
        key: "tc",
        title: "TC 接管（clsact + bpf 分类器）",
        ok: tc,
        required: true,
        detail: tc_d.join("；"),
        advice: ADV_TC,
    });
    let (lpm_v4, d4) = status(checks, "lpm_v4");
    items.push(Item {
        key: "lpm_v4",
        title: "IPv4 直连表（LPM trie）",
        ok: lpm_v4,
        required: true,
        detail: d4,
        advice: ADV_LPM,
    });
    let (lpm_v6, d6) = status(checks, "lpm_v6");
    items.push(Item {
        key: "lpm_v6",
        title: "IPv6 直连表（LPM trie）",
        ok: lpm_v6,
        required: true,
        detail: d6,
        advice: ADV_LPM,
    });
    let (cgroup_sock, dc) = status(checks, "cgroup_sock");
    items.push(Item {
        key: "cgroup_sock",
        title: "cgroup v2 套接字钩子（本机接管实验）",
        ok: cgroup_sock,
        required: need.cgroup,
        detail: dc,
        advice: ADV_CGROUP,
    });
    let (btf, db) = status(checks, "btf");
    items.push(Item { key: "btf", title: "BTF", ok: btf, required: false, detail: db, advice: ADV_BTF });

    let mut reasons: Vec<String> =
        items.iter().filter(|i| i.required && !i.ok).map(|i| format!("{}：{}", i.title, i.detail)).collect();
    // conflicts the core refuses to start with (another tc program at our priority, another ip
    // rule on our mark), and any other critical check of the crate
    for c in checks.iter().filter(|c| c.critical && !c.ok) {
        if matches!(c.name.as_str(), "root" | "clsact_lo" | "bpf_load") {
            continue;
        }
        let conflict = c.name.starts_with("tc_prio_") || c.name == "steer_mark_unused";
        reasons.push(if conflict { format!("冲突：{}", c.detail) } else { format!("{}：{}", c.name, c.detail) });
        if conflict && !items.iter().any(|i| i.key == "conflict") {
            items.push(Item {
                key: "conflict",
                title: "tc 优先级 / fwmark 冲突",
                ok: false,
                required: true,
                detail: c.detail.clone(),
                advice: ADV_CONFLICT,
            });
        }
    }
    let mut warnings: Vec<String> =
        items.iter().filter(|i| !i.required && !i.ok).map(|i| format!("{}：{}", i.title, i.detail)).collect();
    for (name, what) in
        [("lpm_kernel", "内核 LPM 风险"), ("dummy_link", "虚拟 IPv6"), ("bpffs", "bpffs"), ("uplinks", "上行网卡")]
    {
        if let Some(c) = find(checks, name).filter(|c| !c.ok) {
            warnings.push(format!("{what}：{}", c.detail));
        }
    }
    let ok = reasons.is_empty();
    let conclusion = if !ok {
        "缺少必要的 eBPF 能力：模块不会启动，也不会自动换用其他接管方式".to_string()
    } else if warnings.is_empty() {
        "eBPF 能力预检通过".to_string()
    } else {
        "eBPF 能力预检通过，但有注意事项".to_string()
    };
    Report {
        kernel,
        tc,
        lpm_v4,
        lpm_v6,
        cgroup_sock,
        btf,
        ok,
        plane: if need.cgroup { "cgroup" } else { "tc" },
        reasons,
        warnings,
        conclusion,
        items,
        checks: checks.to_vec(),
    }
}

impl Report {
    pub fn to_value(&self, at: u64) -> Value {
        let strs = |v: &[String]| Value::Arr(v.iter().map(|s| Value::str(s.clone())).collect());
        let mut m = Map::new();
        m.insert("tc", Value::Bool(self.tc));
        m.insert("lpm_v4", Value::Bool(self.lpm_v4));
        m.insert("lpm_v6", Value::Bool(self.lpm_v6));
        m.insert("cgroup_sock", Value::Bool(self.cgroup_sock));
        m.insert("btf", Value::Bool(self.btf));
        m.insert("kernel", Value::str(self.kernel.clone()));
        m.insert("ok", Value::Bool(self.ok));
        m.insert("reasons", strs(&self.reasons));
        m.insert("plane", Value::str(self.plane));
        m.insert("conclusion", Value::str(self.conclusion.clone()));
        m.insert("warnings", strs(&self.warnings));
        m.insert(
            "items",
            Value::Arr(
                self.items
                    .iter()
                    .map(|i| {
                        let mut o = Map::new();
                        o.insert("key", Value::str(i.key));
                        o.insert("title", Value::str(i.title));
                        o.insert("ok", Value::Bool(i.ok));
                        o.insert("required", Value::Bool(i.required));
                        o.insert("detail", Value::str(i.detail.clone()));
                        o.insert("advice", Value::str(if i.ok { "" } else { i.advice }));
                        Value::Obj(o)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "checks",
            Value::Arr(
                self.checks
                    .iter()
                    .map(|c| {
                        let mut o = Map::new();
                        o.insert("name", Value::str(c.name.clone()));
                        o.insert("ok", Value::Bool(c.ok));
                        o.insert("critical", Value::Bool(c.critical));
                        o.insert("detail", Value::str(c.detail.clone()));
                        Value::Obj(o)
                    })
                    .collect(),
            ),
        );
        m.insert("at", Value::Num(at as f64));
        Value::Obj(m)
    }

    /// The report for people: conclusion, what is missing and why, what to do.
    pub fn text(&self) -> String {
        let mut s = format!("结论：{}\n", self.conclusion);
        if !self.kernel.is_empty() {
            s.push_str(&format!("内核：{}\n", self.kernel));
        }
        s.push_str(&format!("本机接管方式：{}\n", self.plane));
        for i in &self.items {
            let mark = if i.ok {
                "通过"
            } else if i.required {
                "缺少（必要）"
            } else {
                "不可用（非必要）"
            };
            s.push_str(&format!("\n{} · {}\n  {}\n", i.title, mark, i.detail));
            if !i.ok {
                s.push_str(&format!("  建议：{}\n", i.advice));
            }
        }
        for w in self.warnings.iter().filter(|w| !self.items.iter().any(|i| w.starts_with(i.title))) {
            s.push_str(&format!("\n注意：{w}\n"));
        }
        s.push_str("\n只检查内核能力：数据面程序的实际加载与挂载以核心启动日志（GET /ebpf）为准。\n");
        s
    }
}

/// The crate's raw checks from a saved probe (`{"ok":..,"checks":[{name,ok,critical,detail}]}`,
/// the format of core-ebpf's `Probe` and of run/ebpf.probe.json's `checks`).
pub fn checks_from_json(text: &str) -> Option<Vec<ProbeCheck>> {
    let v = parse(text.trim()).ok()?;
    let arr = v.get("checks")?.as_arr()?;
    Some(
        arr.iter()
            .map(|c| ProbeCheck {
                name: c.get("name").and_then(Value::as_str).unwrap_or("").into(),
                ok: matches!(c.get("ok"), Some(Value::Bool(true))),
                critical: matches!(c.get("critical"), Some(Value::Bool(true))),
                detail: c.get("detail").and_then(Value::as_str).unwrap_or("").into(),
            })
            .collect(),
    )
}

fn need_of(e: &crate::ebpf::Eb) -> Need {
    Need { cgroup: crate::ebpf::local_plane(&e.local_plane()).is_some() }
}

/// Run the probe now: core-ebpf's checks with the configuration the core would get (or, for the
/// tests, CONCORD_EBPF_PROBE_FILE: a saved probe to read instead).
pub fn run(p: &Paths) -> Report {
    let e = crate::ebpf::Eb::new(p);
    let checks = match std::env::var_os("CONCORD_EBPF_PROBE_FILE") {
        Some(f) => fs::read_to_string(&f).ok().and_then(|t| checks_from_json(&t)).unwrap_or_default(),
        None => Ebpf::probe(&e.probe_config()).checks,
    };
    report(&checks, need_of(&e))
}

/// run/ebpf.probe.json (atomic)
pub fn save(p: &Paths, r: &Report) -> Value {
    let v = r.to_value(now_secs());
    let f = p.run.join("ebpf.probe.json");
    let tmp = f.with_extension("json.tmp");
    let _ = fs::create_dir_all(&p.run);
    if fs::write(&tmp, format!("{}\n", compact(&v))).is_ok() {
        let _ = fs::rename(&tmp, &f);
    }
    v
}

/// The check before `service start` starts the core: None when it is skipped (not root, and no
/// CONCORD_EBPF_PROBE_FILE: the data plane cannot run there anyway, e.g. the tests' sandboxes),
/// else the saved report.
pub fn preflight(p: &Paths) -> Option<Report> {
    if std::env::var_os("CONCORD_EBPF_PROBE_FILE").is_none() && unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let r = run(p);
    save(p, &r);
    Some(r)
}

/// One line for service.log / run/last_error when the preflight refuses the start.
pub fn refusal(r: &Report) -> String {
    format!("eBPF 能力不足，模块不启动（不会自动降级）：{}", r.reasons.join("；"))
}

/// `concordd ebpf probe [--json]`: exit 0 when every required capability is there, 4 when not.
pub fn main(p: &Paths, args: &[String]) -> i32 {
    let r = run(p);
    let v = save(p, &r);
    let mut o = std::io::stdout().lock();
    let _ = if args.iter().any(|a| a == "--json") {
        writeln!(o, "{}", compact(&v))
    } else if args.iter().any(|a| a == "--pretty") {
        writeln!(o, "{}", pretty(&v))
    } else {
        write!(o, "{}", r.text())
    };
    if r.ok {
        0
    } else {
        4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(name: &str, ok: bool, critical: bool, detail: &str) -> ProbeCheck {
        ProbeCheck { name: name.into(), ok, critical, detail: detail.into() }
    }

    /// a 5.15 GKI phone as the crate reports it (root, no object in concordd)
    fn phone() -> Vec<ProbeCheck> {
        vec![
            c("kernel", true, false, "5.15.148-android14-11 aarch64"),
            c("root", true, true, "euid 0"),
            c("bpffs", true, false, "/sys/fs/bpf"),
            c("tc_prog", true, false, "tc 分类器程序（sched_cls）可以加载"),
            c("lpm_v4", true, false, "IPv4 LPM trie 可以创建"),
            c("lpm_v6", true, false, "IPv6 LPM trie 可以创建"),
            c("btf", true, false, "可以加载 BTF；有内核 BTF"),
            c("cgroup_sock", true, false, "cgroup v2 在 /sys/fs/cgroup"),
            c("bpf_object", false, false, "这个进程没有内嵌 eBPF 对象"),
            c("clsact_lo", true, true, "clsact on lo already present"),
            c("tc_prio_lo_ingress_free", true, true, "tc prio 1 on lo ingress is free"),
            c("steer_mark_unused", true, true, "no other ip rule matches fwmark bit 0x10000000"),
        ]
    }

    fn set(v: &mut [ProbeCheck], name: &str, ok: bool, detail: &str) {
        let x = v.iter_mut().find(|x| x.name == name).unwrap();
        x.ok = ok;
        x.detail = detail.into();
    }

    #[test]
    fn a_capable_phone_passes() {
        let r = report(&phone(), Need::default());
        assert!(r.ok && r.tc && r.lpm_v4 && r.lpm_v6 && r.cgroup_sock && r.btf, "{r:?}");
        assert_eq!(r.kernel, "5.15.148-android14-11 aarch64");
        assert!(r.reasons.is_empty() && r.warnings.is_empty());
        assert_eq!(r.conclusion, "eBPF 能力预检通过");
        assert_eq!(r.plane, "tc");
        // the object missing in concordd is not a failure
        assert!(!r.text().contains("bpf_object"));
    }

    #[test]
    fn missing_required_capabilities_are_reasons() {
        let mut v = phone();
        set(&mut v, "lpm_v6", false, "IPv6 LPM trie 创建失败：内核不认识这个类型或参数");
        set(&mut v, "tc_prog", false, "tc 分类器程序加载失败：权限不足");
        let r = report(&v, Need::default());
        assert!(!r.ok && !r.tc && r.lpm_v4 && !r.lpm_v6);
        assert_eq!(r.reasons.len(), 2, "{:?}", r.reasons);
        assert!(r.reasons[0].starts_with("TC 接管") && r.reasons[0].contains("权限不足"));
        assert!(r.reasons[1].starts_with("IPv6 直连表"));
        assert!(r.conclusion.contains("不会自动换用"));
        let t = r.text();
        assert!(
            t.starts_with("结论：缺少必要的 eBPF 能力") && t.contains("建议：") && t.contains("CONFIG_NET_CLS_BPF")
        );
        assert!(refusal(&r).starts_with("eBPF 能力不足，模块不启动（不会自动降级）：TC 接管"));
    }

    #[test]
    fn cgroup_hooks_are_required_only_for_the_cgroup_plane() {
        let mut v = phone();
        set(&mut v, "cgroup_sock", false, "没有挂载 cgroup v2");
        let tc = report(&v, Need { cgroup: false });
        assert!(tc.ok && !tc.cgroup_sock);
        assert_eq!(tc.conclusion, "eBPF 能力预检通过，但有注意事项");
        assert!(tc.warnings[0].contains("没有挂载 cgroup v2"));
        let cg = report(&v, Need { cgroup: true });
        assert!(!cg.ok && cg.plane == "cgroup");
        assert!(cg.reasons[0].starts_with("cgroup v2 套接字钩子"));
    }

    #[test]
    fn btf_and_risky_kernels_only_warn() {
        let mut v = phone();
        set(&mut v, "btf", false, "不能加载 BTF");
        v.push(c("lpm_kernel", false, false, "kernel 6.6.30 is in 6.6.0-6.6.46"));
        let r = report(&v, Need::default());
        assert!(r.ok && !r.btf);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
    }

    #[test]
    fn conflicts_and_no_root() {
        let mut v = phone();
        set(&mut v, "tc_prio_lo_ingress_free", false, "tc prio 1 on lo ingress is used by bpf box_tc");
        let r = report(&v, Need::default());
        assert!(!r.ok && r.tc);
        assert_eq!(r.reasons, vec!["冲突：tc prio 1 on lo ingress is used by bpf box_tc".to_string()]);
        assert!(r.items.iter().any(|i| i.key == "conflict" && i.advice.contains("EBPF_TC_PRIO")));
        // unprivileged: no clsact check at all
        let v: Vec<ProbeCheck> = phone()
            .into_iter()
            .filter(|x| !x.name.starts_with("clsact") && !x.name.starts_with("tc_prio"))
            .map(|mut x| {
                if x.name == "root" {
                    x.ok = false;
                    x.detail = "euid 2000".into();
                }
                x
            })
            .collect();
        let r = report(&v, Need::default());
        assert!(!r.ok && !r.tc);
        assert!(r.reasons[0].starts_with("root 权限：euid 2000"));
        assert!(r.reasons[1].contains("需要 root"));
    }

    #[test]
    fn json_has_the_contract_fields_and_the_raw_checks() {
        let r = report(&phone(), Need::default());
        let v = r.to_value(1767000000);
        let t = compact(&v);
        assert!(
            t.starts_with("{\"tc\":true,\"lpm_v4\":true,\"lpm_v6\":true,\"cgroup_sock\":true,\"btf\":true,\"kernel\":"),
            "{t}"
        );
        for k in ["ok", "reasons", "conclusion", "items", "checks", "at", "plane", "warnings"] {
            assert!(v.get(k).is_some(), "{k}");
        }
        // the raw checks read back (fake6.rs reads dummy_link from them)
        let back = checks_from_json(&t).unwrap();
        assert_eq!(back, phone());
    }
}
