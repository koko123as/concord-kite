//! Golden tests for the profile generator (concordd gen): subscription / profile input ->
//! generated profile.gen.yaml. (Was tests/gen.sh.)
//! Outputs are compared by meaning (tests/gen/norm.py parses both sides into canonical JSON, so
//! anchors / merge keys / quoting / key order do not matter); stderr (the WARN / INFO / ERROR
//! lines `concordd service` shows) and run/skipped.txt are compared exactly.
//! No device: the core used by sanitize is a stub that rejects nodes of "type: bogus" (python3).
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

const CORE_STUB: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -d ] && d=$2; shift; done
python3 - "$d/p.yaml" <<'PY'
import sys, yaml
px = (yaml.safe_load(open(sys.argv[1], encoding="utf-8")) or {}).get("proxies") or []
bad = [i for i, p in enumerate(px) if isinstance(p, dict) and p.get("type") == "bogus"]
print("ERROR initial proxy provider v error: proxy %d error" % bad[0] if bad else "INFO started")
PY
"#;

impl Gen {
    fn setup(&mut self) {
        let d = &self.d;
        rm(d);
        for s in ["scripts", "bin", "lib", "run", "profiles", "override"] {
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
        write_exec(d.join("lib/ld-musl-aarch64.so.1"), CORE_STUB);
        write(d.join("bin/concord"), "");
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
            .env("OVERRIDE_NO_DROP", "1"));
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
            let norm = repo().join("tests/gen/norm.py");
            let got = run(Command::new("python3").arg(&norm).arg(&out));
            if got.rc != 0 {
                c.bad(format!("{name}: output is not YAML: {}", got.err.lines().next().unwrap_or("")));
                return;
            }
            let want = run(Command::new("python3").arg(&norm).arg(gold.join(format!("{name}.yaml"))));
            if got.out != want.out {
                f.push_str(" output differs");
                write(t.join("got.json"), &got.out);
                write(t.join("want.json"), &want.out);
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
    need_pyyaml();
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

    // ---- errors
    g.setup();
    g.profile("pf", "full", None);
    g.case(&mut c, "full-not-downloaded", 1);
    g.setup();
    g.profile("pf", "full", Some("notprofile.yaml"));
    g.case(&mut c, "full-not-a-profile", 1);
    c.done();
}
