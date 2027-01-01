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
    g.case(&mut c, "nodes-basic", 0);
    g.setup();
    g.profile("pa", "nodes", None);
    g.case(&mut c, "nodes-not-downloaded", 0);
    g.setup();
    g.profile("pa", "nodes", Some("nodes.yaml"));
    g.ini("SUB_DNS", "1");
    g.case(&mut c, "nodes-sub-dns", 0); // provider's own dns block
    g.setup();
    g.profile("pa", "nodes", Some("nodes.yaml"));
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
    full(&mut g, "full.yaml");
    g.opt("IPV6", "1");
    g.case(&mut c, "full-ipv6-option", 0);
    full(&mut g, "full.yaml");
    // schema 6: the core speaks IPv6 when an enabled eBPF path takes IPv6 (was IPV6_TPROXY=1);
    // here both paths' IPv6 off, so only the override's IPV6 would turn it on
    g.ini("EBPF_LOCAL_IPV6", "0");
    g.ini("EBPF_SHARED_IPV6", "0");
    g.case(&mut c, "full-ipv6-paths-off", 0);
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
        // (was: run/kited/uids written, kited's --uid-file; the uids are the listener's own now)
        let y = read(g.t.join("out.yaml"));
        let inc = y.split("\"include-uid\": [").nth(1).and_then(|r| r.split(']').next()).unwrap_or("");
        let uids: Vec<&str> = inc.split([',', ' ', '\n']).filter(|w| !w.is_empty()).collect();
        c.check(
            uids.contains(&"10100") && uids.contains(&"1010100") && !uids.contains(&"10101"),
            "ebpf-apps-proxy: the selected apps' uids (users 0 and 10) in the listener's include-uid",
            format!("include-uid: {inc:?}"),
        );
        c.check(!g.d.join("run/kited").exists(), "ebpf-apps-proxy: no run/kited (no uid file)", "run/kited written");
    }
    full(&mut g, "full.yaml");
    g.ini("APP_MODE", "bypass");
    g.ini("BYPASS_PACKAGES", "\"com.example.video\"");
    g.ini("EBPF_SHARED_ENABLED", "0");
    g.case(&mut c, "ebpf-apps-bypass-no-hotspot", 0);
    full(&mut g, "full.yaml");
    g.ini("EBPF_SHARED_ENABLED", "1");
    g.ini("EBPF_SHARED_INTERFACE", "\"ap0 rndis0\"");
    g.ini("EBPF_LOCAL_IPV6", "1");
    g.ini("EBPF_SHARED_IPV6", "1");
    g.ini("IPV6_FAKE", "1");
    g.ini("FAKE6_PREFER", "ipv6");
    g.ini("ROUTING_MARK", "0x4000000");
    g.ini("EBPF_TC_PRIORITY", "3");
    g.ini("DNS_UPSTREAMS", "\"1.1.1.1\"");
    g.case(&mut c, "ebpf-settings", 0); // shared path, IPv6 + fake IPv6, own mark / prio / DNS
    full(&mut g, "full-ebpf.yaml");
    g.case(&mut c, "ebpf-from-subscription-dropped", 0); // the subscription's own ebpf: is replaced

    // ---- kite-cn (kitecn.rs) and the listener's local data plane; the eBPF CN direct gate
    // (cngate.rs / cnx.rs: direct-cn in the old ebpf: section, run/cn_direct.json, the uid exclusion
    // file) is gone with b3 step 5 (MIGRATION.md): kite-cn is a bypass rule set, no rule-order gate
    if only.is_empty() {
        let out = g.t.join("cn.yaml");
        let gen_cn = |g: &Gen| {
            run(Command::new(concordd())
                .arg("gen")
                .arg(&out)
                .current_dir(&g.d)
                .env("CONCORD_DIR", &g.d)
                .env("CONCORD_JS_TMP", g.t.path())
                .env("OVERRIDE_NO_DROP", "1"))
        };
        let cnf = g.d.join("run/providers/kite-cn.txt");
        let rule_sets = |y: &str, path: &str| -> Vec<String> {
            // the listener's bypass-rule-set of one path ("local" / "shared")
            let Some(sec) = y.split(&format!("\"{path}\": {{")).nth(1) else { return Vec::new() };
            let sec = sec.split('}').next().unwrap_or("");
            sec.split("\"bypass-rule-set\": [")
                .nth(1)
                .and_then(|r| r.split(']').next())
                .unwrap_or("")
                .split(',')
                .map(|w| w.trim().trim_matches('"').to_string())
                .filter(|w| !w.is_empty())
                .collect()
        };
        // default (both *_BYPASS_CN=1): kite-cn named by the local path and declared as a file
        // rule-provider; gen never waits on the network, the missing list is written empty
        full(&mut g, "full.yaml");
        rm(&cnf);
        let o = gen_cn(&g);
        let y = read(&out);
        c.check(
            o.rc == 0 && rule_sets(&y, "local") == ["kite-bypass", "kite-cn"],
            "kite-cn: EBPF_LOCAL_BYPASS_CN=1 (default) -> local bypass-rule-set [kite-bypass, kite-cn]",
            &y,
        );
        c.check(
            y.contains("\"path\": \"./providers/kite-cn.txt\"") && !y.contains("direct-cn"),
            "kite-cn: file rule-provider ./providers/kite-cn.txt, no direct-cn",
            &y,
        );
        c.check(
            cnf.is_file() && read(&cnf).is_empty(),
            "kite-cn: missing list written empty (no download in gen)",
            read(&cnf),
        );
        c.check(
            !g.d.join("run/cn_direct.json").exists(),
            "kite-cn: no run/cn_direct.json",
            "run/cn_direct.json written",
        );
        // a downloaded list is the updater's (kitecn.rs): gen leaves it alone
        write(&cnf, "1.0.1.0/24\n240e::/20\n");
        gen_cn(&g);
        c.check(read(&cnf) == "1.0.1.0/24\n240e::/20\n", "kite-cn: gen keeps the downloaded list", read(&cnf));
        // local off: kite-bypass only; the provider stays declared for the shared path
        g.ini("EBPF_LOCAL_BYPASS_CN", "0");
        g.ini("EBPF_SHARED_ENABLED", "1");
        g.ini("EBPF_SHARED_INTERFACE", "\"ap0\"");
        gen_cn(&g);
        let y = read(&out);
        c.check(
            rule_sets(&y, "local") == ["kite-bypass"] && rule_sets(&y, "shared") == ["kite-bypass", "kite-cn"],
            "kite-cn: EBPF_LOCAL_BYPASS_CN=0 / EBPF_SHARED_BYPASS_CN=1 -> only the shared path names kite-cn",
            &y,
        );
        // the user's own rule set after kite-cn, each once
        g.ini("EBPF_SHARED_BYPASS_CN", "0");
        g.ini("EBPF_SHARED_BYPASS_RULE_SET", "\"kite-cn my_ips\"");
        gen_cn(&g);
        let y = read(&out);
        c.check(
            rule_sets(&y, "shared") == ["kite-bypass", "kite-cn", "my_ips"],
            "kite-cn: named by hand with *_BYPASS_CN=0 -> kept once, after kite-bypass",
            &y,
        );
        // EBPF_LOCAL_DATA_PLANE (was EBPF_LOCAL_PLANE tc / cgroup in the ebpf: section): the
        // listener's local data-plane; the old key is not read
        full(&mut g, "full.yaml");
        gen_cn(&g);
        c.check(
            read(&out).contains("\"data-plane\": \"socket_assign\""),
            "local data plane: socket_assign by default",
            read(&out),
        );
        g.ini("EBPF_LOCAL_DATA_PLANE", "\"cgroup\"");
        gen_cn(&g);
        let y = read(&out);
        c.check(
            y.lines().any(|l| l.contains("\"data-plane\"") && l.contains("cgroup")) && !y.contains("local-plane"),
            "local data plane: EBPF_LOCAL_DATA_PLANE=cgroup -> local data-plane cgroup",
            &y,
        );
        full(&mut g, "full.yaml");
        g.ini("EBPF_LOCAL_PLANE", "\"cgroup\"");
        gen_cn(&g);
        c.check(
            !read(&out).lines().any(|l| l.contains("\"data-plane\"") && l.contains("cgroup")),
            "local data plane: the retired EBPF_LOCAL_PLANE=cgroup is not read",
            read(&out),
        );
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
