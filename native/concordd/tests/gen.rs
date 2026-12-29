//! Golden tests for the profile generator (concordd gen): subscription / profile input ->
//! generated profile.gen.yaml. (Was tests/gen.sh.)
//! Outputs are compared by meaning (common/yaml.rs, was tests/gen/norm.py, parses both sides into
//! canonical JSON, so anchors / merge keys / quoting / key order do not matter); stderr (the WARN / INFO / ERROR
//! lines `concordd service` shows) and run/skipped.txt are compared exactly.
//! No device: the core used by sanitize is the multi-call stub (common/stub.rs), which rejects
//! nodes of "type: bogus".
//! UPDATE_GOLDEN=1 rewrites tests/gen/golden/ from the current output (review the diff!); ONLY=case
//! limits a run to one case. The goldens were recorded from the r8-fix29 awk generator; the cases
//! where it was wrong were re-recorded from gen.mjs (see CHANGELOG r8-fix30).
mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;

/// QuickJS for the override scripts: the module's aarch64 qjs, natively or through qemu-aarch64.
pub fn qjs_tool(dir: &Path) -> Option<PathBuf> {
    let q = std::env::var_os("QJS_BIN").map(PathBuf::from).unwrap_or_else(|| repo().join("files/bin/qjs"));
    mkdirs(dir);
    let tool = dir.join("qjs");
    if q.is_file() && run(Command::new(&q).args(["-e", "void 0"])).rc == 0 {
        symlink(&q, &tool);
        return Some(tool);
    }
    if q.is_file() && have("qemu-aarch64") {
        write_exec(&tool, &format!("#!/bin/sh\nexec qemu-aarch64 \"{}\" \"$@\"\n", q.display()));
        return Some(tool);
    }
    None
}

struct Gen {
    t: Tmp,
    d: PathBuf,
    qjs: PathBuf,
    no_sub_dns: bool,
}

impl Gen {
    fn setup(&mut self) {
        let d = &self.d;
        rm(d);
        for s in ["scripts", "bin", "run", "profiles", "override"] {
            mkdirs(d.join(s));
        }
        let repo = repo();
        for e in std::fs::read_dir(repo.join("files/scripts")).unwrap().flatten() {
            if e.path().is_file() {
                copy(e.path(), d.join("scripts").join(e.file_name()));
            }
        }
        copy(repo.join("files/settings.ini"), d.join("settings.ini"));
        copy(repo.join("files/profile.yaml"), d.join("profile.yaml"));
        write(d.join("token"), "tok123\n");
        write(d.join("override/options"), "LOG_LEVEL=\nIPV6=0\nSNIFFER=1\n");
        symlink(&self.qjs, d.join("bin/qjs"));
        // the core sanitize runs (bin/concord run ... -d DIR, the static core directly): the
        // stub rejects the first proxy of type bogus in DIR/p.yaml
        stub_with(d.join("bin/concord"), "sanitize-core", &[]);
        self.no_sub_dns = false;
    }
    fn ini(&self, k: &str, v: &str) {
        set_ini(&self.d.join("settings.ini"), k, v);
    }
    fn opt(&self, k: &str, v: &str) {
        sed_key(&self.d.join("override/options"), k, v);
    }
    /// a downloaded profile (no fixture: URL only, not downloaded yet)
    fn profile(&self, id: &str, mode: &str, fixture: Option<&str>) {
        let p = self.d.join("profiles").join(id);
        mkdirs(&p);
        write(p.join("meta"), format!("name={id}\ntype=url\nmode={mode}\nupdated=1700000000\n"));
        write(p.join("url"), format!("https://sub.example.com/{id}?token=secret\n"));
        if let Some(f) = fixture {
            copy(repo().join("tests/gen/fixtures").join(f), p.join("config.yaml"));
        }
        write(self.d.join("profiles/current"), format!("{id}\n"));
        append(self.d.join("profiles/order"), format!("{id}\n"));
    }
    fn fx(&self, name: &str, to: &str) {
        copy(repo().join("tests/gen/fixtures").join(name), self.d.join(to));
    }

    fn case(&self, c: &mut Checks, name: &str, want_rc: i32) {
        if let Ok(only) = std::env::var("ONLY") {
            if !only.is_empty() && only != name {
                return;
            }
        }
        let t = &self.t;
        let out = t.join("out.yaml");
        rm(&out);
        let o = run(Command::new(concordd())
            .arg("gen")
            .arg(&out)
            .current_dir(&self.d)
            .env("CONCORD_DIR", &self.d)
            .env("CONCORD_JS_TMP", t.path())
            .env("NO_SUB_DNS", if self.no_sub_dns { "1" } else { "" })
            .env("OVERRIDE_NO_DROP", "1")
            // the per-app selection's sources (the ebpf: section's uids)
            .env("CONCORD_PKG_LIST", t.join("packages.list"))
            .env("CONCORD_USER_DIR", t.join("users")));
        // the ebpf: section names files under the data directory: the device's path in the golden
        if o.rc == 0 && out.is_file() {
            write(&out, read(&out).replace(&self.d.display().to_string(), "/data/adb/concord"));
        }
        let lvl = Regex::new(r"^(WARN|INFO|ERROR):").unwrap();
        let err: String = o.err.lines().filter(|l| lvl.is_match(l)).map(|l| format!("{l}\n")).collect();
        let skipped = read(self.d.join("run/skipped.txt"));
        if o.rc != want_rc {
            let tail: Vec<&str> = o.err.lines().rev().take(5).collect();
            c.bad(format!("{name}: exit {}, want {want_rc} {:?}", o.rc, tail));
            return;
        }
        let gold = repo().join("tests/gen/golden");
        if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
            if o.rc == 0 {
                copy(&out, gold.join(format!("{name}.yaml")));
            } else {
                rm(gold.join(format!("{name}.yaml")));
            }
            write(gold.join(format!("{name}.err")), &err);
            if skipped.is_empty() {
                rm(gold.join(format!("{name}.skipped")));
            } else {
                write(gold.join(format!("{name}.skipped")), &skipped);
            }
            c.ok(format!("{name} (golden written)"));
            return;
        }
        let mut f = String::new();
        if o.rc == 0 {
            let got = match yaml::norm(&out) {
                Ok(j) => j,
                Err(e) => {
                    c.bad(format!("{name}: output is not YAML: {}", e.lines().next().unwrap_or("")));
                    return;
                }
            };
            let want =
                yaml::norm(&gold.join(format!("{name}.yaml"))).unwrap_or_else(|e| format!("golden is not YAML: {e}\n"));
            if got != want {
                f.push_str(" output differs");
                write(t.join("got.json"), &got);
                write(t.join("want.json"), &want);
                let d = run(Command::new("diff").arg("-u").arg(t.join("want.json")).arg(t.join("got.json")));
                println!("{}", d.out.lines().take(40).map(|l| format!("     | {l}")).collect::<Vec<_>>().join("\n"));
            }
            if !read(&out).starts_with("# ge") {
                f.push_str(" header comment missing");
            }
        }
        let want_err = read(gold.join(format!("{name}.err")));
        if err != want_err {
            f.push_str(" stderr differs");
            println!("     | want: {want_err:?}\n     | got:  {err:?}");
        }
        let want_sk = read(gold.join(format!("{name}.skipped")));
        if skipped != want_sk {
            f.push_str(" skipped.txt differs");
            println!("     | want: {want_sk:?}\n     | got:  {skipped:?}");
        }
        if f.is_empty() {
            c.ok(name)
        } else {
            c.bad(format!("{name}:{f}"))
        }
    }
}

/// The generated profile's ebpf: section has `direct-cn-modes: [rule, direct]` (strict CN mode),
/// however the output spaces or breaks the list.
fn strict_modes(y: &str) -> bool {
    let flat: String = y.chars().filter(|c| !c.is_whitespace()).collect();
    flat.contains("\"direct-cn-modes\":[\"rule\",\"direct\"]")
}

#[test]
fn gen() {
    let mut c = Checks::new("gen");
    let t = Tmp::new("gen");
    let qjs = qjs_tool(&t.join("tools")).expect("no runnable qjs (aarch64 host or qemu-aarch64 needed)");
    let d = t.join("data");
    let mut g = Gen { t, d, qjs, no_sub_dns: false };
    let only = std::env::var("ONLY").unwrap_or_default();

    // ---- legacy (no profiles)
    g.setup();
    g.case(&mut c, "legacy-first-install", 0); // template, no SUB_URL: DIRECT only
    g.setup();
    g.ini("SUB_URL", "\"https://sub.example.com/x?a=1&b=2#frag\"");
    g.case(&mut c, "legacy-sub-url", 0);
    g.setup();
    g.fx("full.yaml", "profile.yaml");
    g.fx("rules.txt", "override/rules");
    g.case(&mut c, "legacy-own-profile-rules", 0);

    // ---- nodes mode
    g.setup();
    g.profile("pa", "nodes", Some("nodes.yaml"));
    g.ini("SKIP_BAD_NODES", "0");
    g.case(&mut c, "nodes-basic", 0);
    g.setup();
    g.profile("pa", "nodes", Some("nodes.yaml"));
    g.case(&mut c, "nodes-sanitize", 0); // bogus node dropped from the provider file
    if only.is_empty() {
        c.not(&g.d.join("run/providers/sub.yaml"), "dummy-bad", "nodes-sanitize: provider file cleaned");
    }
    g.setup();
    g.profile("pa", "nodes", None);
    g.case(&mut c, "nodes-not-downloaded", 0);
    g.setup();
    g.profile("pa", "nodes", Some("nodes.yaml"));
    g.ini("SKIP_BAD_NODES", "0");
    g.ini("SUB_DNS", "1");
    g.case(&mut c, "nodes-sub-dns", 0); // provider's own dns block
    g.setup();
    g.profile("pa", "nodes", Some("nodes.yaml"));
    g.ini("SKIP_BAD_NODES", "0");
    g.fx("rules.txt", "profiles/pa/rules");
    g.case(&mut c, "nodes-rules", 0);

    // ---- full mode
    let full = |g: &mut Gen, fx: &str| {
        g.setup();
        g.profile("pf", "full", Some(fx));
    };
    full(&mut g, "full.yaml");
    g.case(&mut c, "full-basic", 0);
    full(&mut g, "full.yaml");
    g.ini("SUB_DNS", "1");
    g.case(&mut c, "full-sub-dns-missing", 0); // no dns block: built-in
    full(&mut g, "full-dns.yaml");
    g.ini("SUB_DNS", "1");
    g.case(&mut c, "full-sub-dns", 0); // undefined rule-set dropped
    full(&mut g, "full-dns-flow.yaml");
    g.ini("SUB_DNS", "1");
    g.case(&mut c, "full-sub-dns-flow", 0); // flow-style dns block, "rule-set:a,b"
    full(&mut g, "full-dns-proxied.yaml");
    g.ini("SUB_DNS", "1");
    g.case(&mut c, "full-sub-dns-proxied", 0); // DoH through a group, no proxy-server-nameserver: plain one added
    full(&mut g, "full-dns.yaml");
    g.ini("SUB_DNS", "1");
    g.no_sub_dns = true;
    g.case(&mut c, "full-no-sub-dns-env", 0);
    full(&mut g, "full-dns.yaml");
    g.ini("SUB_DNS", "0");
    g.case(&mut c, "full-sub-dns-off", 0);
    full(&mut g, "full.yaml");
    g.fx("rules.txt", "profiles/pf/rules");
    g.case(&mut c, "full-custom-rules", 0);
    full(&mut g, "sanitize.yaml");
    g.case(&mut c, "full-sanitize", 0);
    full(&mut g, "sanitize.yaml");
    g.ini("SKIP_BAD_NODES", "0");
    g.case(&mut c, "full-sanitize-off", 0);
    full(&mut g, "full.yaml");
    g.opt("IPV6", "1");
    g.case(&mut c, "full-ipv6-option", 0);
    full(&mut g, "full.yaml");
    g.ini("IPV6_TPROXY", "1");
    g.case(&mut c, "full-ipv6-tproxy", 0);
    full(&mut g, "full.yaml");
    g.opt("SNIFFER", "0");
    g.case(&mut c, "full-sniffer-off", 0);
    full(&mut g, "full.yaml");
    g.opt("LOG_LEVEL", "debug");
    g.case(&mut c, "full-log-level-option", 0);
    full(&mut g, "full.yaml");
    let cfg = g.d.join("profiles/pf/config.yaml");
    // sed 's/^log-level: info/log-level: verbose/'
    let txt: String = read(&cfg)
        .split_inclusive('\n')
        .map(|l| match l.strip_prefix("log-level: info") {
            Some(rest) => format!("log-level: verbose{rest}"),
            None => l.to_string(),
        })
        .collect();
    write(&cfg, txt);
    g.case(&mut c, "full-log-level-invalid", 0);
    full(&mut g, "providers.yaml");
    g.case(&mut c, "full-health-tune", 0);
    full(&mut g, "providers.yaml");
    g.ini("HEALTH_MIN_INTERVAL", "90");
    g.case(&mut c, "full-health-min-90", 0);
    full(&mut g, "full.yaml");
    g.ini("HEALTH_TUNE", "0");
    g.ini("KEEPALIVE_TUNE", "0");
    g.case(&mut c, "full-no-tune", 0);
    full(&mut g, "anchors.yaml");
    g.case(&mut c, "full-anchors", 0);
    full(&mut g, "bom-crlf.yaml");
    g.case(&mut c, "full-bom-crlf", 0);
    full(&mut g, "full.yaml");
    g.fx("script.js", "profiles/pf/script.js");
    g.case(&mut c, "full-override-script", 0);
    full(&mut g, "full.yaml");
    write(g.d.join("profiles/pf/script.js"), "const main = (c) => { throw new Error(\"boom\") }\n");
    g.case(&mut c, "full-override-error", 0);

    // ---- the core's ebpf: section (docs/ebpf-config.md): settings.ini and the per-app selection
    write(g.t.join("packages.list"), "com.example.chat 10100 0 /data/user/0/com.example.chat default 3003\ncom.example.video 10101 0 x default 3003\n");
    // users 0 and 10 (a work profile with the chat app only)
    mkdirs(g.t.join("users/0"));
    mkdirs(g.t.join("users/10/com.example.chat"));
    full(&mut g, "full.yaml");
    g.ini("APP_MODE", "proxy");
    g.ini("PROXY_PACKAGES", "\"com.example.chat com.example.gone\"");
    g.case(&mut c, "ebpf-apps-proxy", 0); // uid-mode proxy, the chat app's uids in users 0 and 10
    if only.is_empty() {
        c.check(
            read(g.d.join("run/kited/uids")) == "10100\n1010100\n",
            "ebpf-apps-proxy: uid-file written with the selected apps' uids",
            format!("run/kited/uids: {:?}", read(g.d.join("run/kited/uids"))),
        );
    }
    full(&mut g, "full.yaml");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.example.video\"");
    g.ini("PROXY_HOTSPOT", "0");
    g.case(&mut c, "ebpf-apps-bypass-no-hotspot", 0);
    full(&mut g, "full.yaml");
    g.ini("PROXY_HOTSPOT", "1");
    g.ini("HOTSPOT_IFACES", "\"ap+ rndis+\"");
    g.ini("IPV6_TPROXY", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6_PREFER", "ipv6");
    g.ini("TPROXY_PORT", "7999");
    g.ini("ROUTING_MARK", "0x4000000");
    g.ini("EBPF_TC_PRIO", "3");
    g.ini("DNS_UPSTREAMS", "\"1.1.1.1\"");
    g.case(&mut c, "ebpf-settings", 0); // hotspot, IPv6 + fake IPv6, own port / mark / prio / DNS
    full(&mut g, "full-ebpf.yaml");
    g.case(&mut c, "ebpf-from-subscription-dropped", 0); // the subscription's own ebpf: is replaced

    // ---- eBPF CN direct (cngate.rs): direct-cn in the ebpf: section only with EBPF_DIRECT_CN=1 and
    // GEOIP,CN,DIRECT before any rule that could route a CN address elsewhere; the outcome and
    // its reason in run/cn_direct.json (status API cnDirect)
    if only.is_empty() {
        let out = g.t.join("cn.yaml");
        let status = |g: &Gen| read(g.d.join("run/cn_direct.json"));
        let gen_cn = |g: &Gen| {
            run(Command::new(concordd())
                .arg("gen")
                .arg(&out)
                .current_dir(&g.d)
                .env("CONCORD_DIR", &g.d)
                .env("CONCORD_JS_TMP", g.t.path())
                .env("OVERRIDE_NO_DROP", "1"))
        };
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "1");
        // the CN lists the ebpf: section names are written from run/Country.mmdb when missing
        let _ = std::fs::remove_dir_all(g.d.join("run/kited"));
        std::fs::copy(repo().join("files/run/Country.mmdb"), g.d.join("run/Country.mmdb")).unwrap();
        let o = gen_cn(&g);
        let y = read(&out);
        c.check(o.rc == 0, "cn-gate: profile generated", o.both());
        let cn4 = std::fs::read_to_string(g.d.join("run/kited/cn4.txt")).unwrap_or_default();
        let cn6 = std::fs::read_to_string(g.d.join("run/kited/cn6.txt")).unwrap_or_default();
        c.check(
            cn4.lines().filter(|l| !l.starts_with('#')).count() > 1000
                && cn6.lines().filter(|l| !l.starts_with('#')).count() > 100,
            "cn-gate: run/kited/cn4.txt and cn6.txt written from run/Country.mmdb",
            format!("cn4 {} bytes, cn6 {} bytes", cn4.len(), cn6.len()),
        );
        c.check(y.contains("\"direct-cn\": true"), "cn-gate: GEOIP,CN,DIRECT first -> direct-cn: true", &y);
        c.check(
            strict_modes(&y),
            "cn-gate: strict -> direct-cn-modes [rule, direct] (off after PATCH /configs to global)",
            &y,
        );
        c.check(
            y.contains("\"direct-v4-file\": \"run/kited/cn4.txt\"")
                && y.contains("\"direct-v6-file\": \"run/kited/cn6.txt\""),
            "cn-gate: both CN list files in the ebpf: section",
            &y,
        );
        let st = status(&g);
        c.check(
            st.contains("\"enabled\":true") && st.contains("\"active\":true") && st.contains("\"reason\":\"\""),
            "cn-gate: run/cn_direct.json says active",
            &st,
        );
        // a custom rule in front (custom rules go first) closes the gate and names the rule
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "1");
        write(g.d.join("profiles/pf/rules"), "DOMAIN-SUFFIX,google.com,PROXY\n");
        let o = gen_cn(&g);
        let y = read(&out);
        c.check(o.rc == 0 && y.contains("\"direct-cn\": false"), "cn-gate: domain rule first -> direct-cn: false", &y);
        c.check(
            !y.contains("direct-v4-file") && !y.contains("direct-v6-file") && !y.contains("direct-cn-modes"),
            "cn-gate: no list files or modes when closed",
            &y,
        );
        let st = status(&g);
        c.check(
            st.contains("\"active\":false")
                && st.contains("\"gateOk\":false")
                && st.contains("\"index\":1")
                && st.contains("第 1 条规则「DOMAIN-SUFFIX,google.com,PROXY」"),
            "cn-gate: status names the rule that stops it",
            &st,
        );
        c.check(o.err.contains("WARN: 第 1 条规则"), "cn-gate: the reason is a WARN line of the generator", o.both());
        // setting off: false, gate still evaluated for the panel, no WARN
        full(&mut g, "cn-gate.yaml");
        let o = gen_cn(&g);
        let y = read(&out);
        let st = status(&g);
        c.check(y.contains("\"direct-cn\": false"), "cn-gate: EBPF_DIRECT_CN=0 (default) -> direct-cn: false", &y);
        c.check(
            st.contains("\"enabled\":false") && st.contains("\"gateOk\":true") && st.contains("\"active\":false"),
            "cn-gate: status reports the gate while the setting is off",
            &st,
        );
        c.check(!o.err.contains("GEOIP,CN,DIRECT"), "cn-gate: nothing said while off", o.both());
        // global mode
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "1");
        let cfg = g.d.join("profiles/pf/config.yaml");
        write(&cfg, read(&cfg).replace("mode: rule", "mode: global"));
        gen_cn(&g);
        c.check(
            read(&out).contains("\"direct-cn\": false") && status(&g).contains("global 模式"),
            "cn-gate: global mode -> direct-cn: false with the reason",
            status(&g),
        );
        // ---- loose mode (EBPF_DIRECT_CN=2, NetProxy bypass_rule_set geoip/cn): direct-cn: true
        // whatever the rules and the mode say; the rules it overrides become warnings
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "2");
        write(g.d.join("profiles/pf/rules"), "DOMAIN-SUFFIX,google.com,PROXY\n");
        let o = gen_cn(&g);
        let y = read(&out);
        let st = status(&g);
        c.check(
            o.rc == 0 && y.contains("\"direct-cn\": true"),
            "cn-loose: domain rule first -> still direct-cn: true",
            &y,
        );
        c.check(!y.contains("direct-cn-modes"), "cn-loose: no direct-cn-modes (every core mode)", &y);
        c.check(
            y.contains("\"direct-v4-file\": \"run/kited/cn4.txt\"")
                && y.contains("\"direct-v6-file\": \"run/kited/cn6.txt\""),
            "cn-loose: both CN list files in the ebpf: section",
            &y,
        );
        c.check(
            st.contains("\"mode\":\"loose\"")
                && st.contains("\"active\":true")
                && st.contains("\"gateOk\":false")
                && st.contains("\"warnings\":[\"第 1 条规则「DOMAIN-SUFFIX,google.com,PROXY」"),
            "cn-loose: status has mode loose, the gate result and the overridden rule as a warning",
            &st,
        );
        c.check(o.err.contains("WARN: 国内直连（宽松）"), "cn-loose: overridden rules are a WARN line", o.both());
        // loose mode is not bound by global mode either
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "\"2\"");
        write(&cfg, read(&cfg).replace("mode: rule", "mode: global"));
        gen_cn(&g);
        let st = status(&g);
        c.check(
            read(&out).contains("\"direct-cn\": true") && st.contains("global 模式：国内 IP 仍在 eBPF 层直连"),
            "cn-loose: global mode -> direct-cn: true, with a warning",
            &st,
        );
        // a clean profile in loose mode: no warnings; strict and off report their mode too
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "2");
        let o = gen_cn(&g);
        let st = status(&g);
        c.check(
            st.contains("\"mode\":\"loose\"") && st.contains("\"warnings\":[]") && !o.err.contains("宽松"),
            "cn-loose: nothing overridden -> no warnings",
            &st,
        );
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "1");
        gen_cn(&g);
        c.check(status(&g).contains("\"mode\":\"strict\""), "cn-gate: status mode strict for 1", status(&g));
        full(&mut g, "cn-gate.yaml");
        gen_cn(&g);
        c.check(status(&g).contains("\"mode\":\"off\""), "cn-gate: status mode off by default", status(&g));
        // every profile gets concordd's ebpf: section, so direct-cn is always decided there
        full(&mut g, "full.yaml");
        g.ini("EBPF_DIRECT_CN", "1");
        gen_cn(&g);
        c.check(
            read(&out).contains("\"direct-cn\""),
            "cn-gate: concordd's ebpf: section always says direct-cn",
            read(&out),
        );
        c.check(status(&g).contains("\"enabled\":true"), "cn-gate: status written for every generation", status(&g));
        // ---- uid exclusion (cnx.rs): a UID rule before GEOIP,CN,DIRECT is covered when its uid is
        // written to run/kited/cn_exclude_uids.txt; when that file cannot be written the rule is a
        // barrier again (X3: the core takes a missing file as "nobody excluded")
        let xf = g.d.join("run/kited/cn_exclude_uids.txt");
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "1");
        write(g.d.join("profiles/pf/rules"), "UID,10500,PROXY\n");
        let _ = std::fs::remove_dir_all(&xf);
        let o = gen_cn(&g);
        let y = read(&out);
        let st = status(&g);
        c.check(
            o.rc == 0
                && y.contains("\"direct-cn\": true")
                && y.contains("\"direct-cn-exclude-uid-file\": \"run/kited/cn_exclude_uids.txt\""),
            "cnx: UID rule first -> covered, direct-cn: true with the exclude file",
            &y,
        );
        c.check(read(&xf).ends_with("\n10500\n"), "cnx: the uid is in run/kited/cn_exclude_uids.txt", read(&xf));
        c.check(
            st.contains("\"active\":true")
                && st.contains("\"uidRules\":[{\"index\":1,")
                && st.contains("\"excludeUids\":1"),
            "cnx: status lists the covered rule",
            &st,
        );
        // the exclude file cannot be written (a directory in its place): strict mode does not
        // let the gate through on the rule it would have covered
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "1");
        write(g.d.join("profiles/pf/rules"), "UID,10500,PROXY\n");
        let _ = std::fs::remove_file(&xf);
        mkdirs(&xf);
        let o = gen_cn(&g);
        let y = read(&out);
        let st = status(&g);
        c.check(
            o.rc == 0 && y.contains("\"direct-cn\": false") && !y.contains("direct-cn-exclude-uid-file"),
            "cnx: exclude file not written -> strict gate closed, no exclude file in ebpf:",
            &y,
        );
        c.check(
            y.starts_with("# generated by Concord TProxy") && yaml::norm(&out).is_ok(),
            "cnx: the profile is still whole after the gate is re-decided",
            &y,
        );
        c.check(
            st.contains("\"active\":false")
                && st.contains("\"gateOk\":false")
                && st.contains("\"index\":1")
                && !st.contains("uidRules"),
            "cnx: status names the uncovered rule as the barrier",
            &st,
        );
        c.check(
            o.err.contains("WARN: 国内直连排除 uid 未写出") && o.err.contains("WARN: 第 1 条规则"),
            "cnx: the write failure and the closed gate are WARN lines",
            o.both(),
        );
        // loose mode: still direct-cn, but the uncovered rule is listed as overridden
        full(&mut g, "cn-gate.yaml");
        g.ini("EBPF_DIRECT_CN", "2");
        write(g.d.join("profiles/pf/rules"), "UID,10500,PROXY\n");
        mkdirs(&xf);
        let o = gen_cn(&g);
        let y = read(&out);
        let st = status(&g);
        c.check(
            o.rc == 0 && y.contains("\"direct-cn\": true") && !y.contains("direct-cn-exclude-uid-file"),
            "cnx-loose: exclude file not written -> direct-cn: true without the exclude file",
            &y,
        );
        c.check(
            st.contains("\"warnings\":[\"第 1 条规则") && !st.contains("uidRules"),
            "cnx-loose: the uncovered rule is a warning",
            &st,
        );
        let _ = std::fs::remove_dir_all(&xf);
        // EBPF_LOCAL_PLANE: tc (the default) leaves local-plane out of the ebpf: section, so the
        // tc data plane is what it always was; only cgroup turns the experimental plane on
        full(&mut g, "full.yaml");
        g.ini("EBPF_LOCAL_PLANE", "\"tc\"");
        gen_cn(&g);
        c.check(
            !read(&out).contains("local-plane"),
            "local-plane: tc (default) -> not in the ebpf: section",
            read(&out),
        );
        full(&mut g, "full.yaml");
        g.ini("EBPF_LOCAL_PLANE", "\"cgroup\"");
        gen_cn(&g);
        let y = read(&out);
        c.check(
            y.lines().any(|l| l.contains("\"local-plane\"") && l.contains("cgroup")),
            "local-plane: EBPF_LOCAL_PLANE=cgroup -> local-plane: cgroup",
            &y,
        );
        g.ini("EBPF_LOCAL_PLANE", "\"tc\"");
        // CONTROLLER_PORT: external-controller is written from the same reading concordd dials
        // (Ini::controller_port, 1-65535 else 9090), never 127.0.0.1:0 or a wrapped port
        let ctl = |y: &str| {
            y.lines()
                .find(|l| l.contains("external-controller") && !l.contains("external-controller-"))
                .map(|l| {
                    l.chars()
                        .filter(|c| !c.is_whitespace() && *c != '"')
                        .collect::<String>()
                        .trim_end_matches(',')
                        .to_string()
                })
                .unwrap_or_default()
        };
        for (v, want) in
            [("9091", "9091"), ("\"9092\"", "9092"), ("0", "9090"), ("70000", "9090"), ("junk", "9090"), ("", "9090")]
        {
            full(&mut g, "full.yaml");
            g.ini("CONTROLLER_PORT", v);
            gen_cn(&g);
            let y = read(&out);
            c.check(
                ctl(&y) == format!("external-controller:127.0.0.1:{want}"),
                format!("controller port: CONTROLLER_PORT={v:?} -> external-controller 127.0.0.1:{want}"),
                ctl(&y),
            );
        }
    }

    // ---- errors
    g.setup();
    g.profile("pf", "full", None);
    g.case(&mut c, "full-not-downloaded", 1);
    g.setup();
    g.profile("pf", "full", Some("notprofile.yaml"));
    g.case(&mut c, "full-not-a-profile", 1);
    c.done();
}
