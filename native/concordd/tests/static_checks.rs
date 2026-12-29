//! Static checks of what ships in the module (no device needed): the panel source and its build,
//! pinned third-party binaries, scripts that moved into concordd and nothing still calling them.
//! (Was tests/static.sh.) REQUIRE_PANEL=1 / REQUIRE_NODE=1 (CI): the built panel and node must
//! be there; elsewhere those checks are skipped without them.
mod common;
use common::*;
use std::path::Path;
use std::process::Command;

fn git_files(repo: &Path, path: &str) -> String {
    run(Command::new("git").arg("-C").arg(repo).args(["ls-files", path])).out
}

fn grep_r(dirs: &[&Path], fixed: &str, ci: bool) -> bool {
    let mut cmd = Command::new("grep");
    cmd.arg(if ci { "-rqi" } else { "-rqF" }).arg("--").arg(fixed);
    for d in dirs {
        cmd.arg(d);
    }
    run(&mut cmd).rc == 0
}

#[test]
fn static_checks() {
    let mut c = Checks::new("static");
    let repo = repo();
    let ui = repo.join("files/run/ui");
    let env1 = |k: &str| std::env::var(k).as_deref() == Ok("1");

    // ---- web panel: source in panel/, built by cargo xtask build-panel into files/run/ui
    let panel = repo.join("panel");
    c.check(
        git_files(&repo, "files/run/ui").is_empty(),
        "files/run/ui not committed",
        "files/run/ui is committed (build output)",
    );
    c.check(
        exists(panel.join("package-lock.json")),
        "panel: package-lock.json committed",
        "panel: no package-lock.json",
    );
    let unpinned = Regex::new(r#""[~^><=*]|"latest""#).unwrap();
    let meta = Regex::new(r#""(node|name|version|type|description|private)""#).unwrap();
    let bad_dep = read(panel.join("package.json")).lines().any(|l| unpinned.is_match(l) && !meta.is_match(l));
    c.check(!bad_dep, "panel: dependency versions pinned", "panel: a dependency version is not pinned exactly");
    // the data plane is eBPF only: no selector, no iptables data plane option anywhere in the panel
    let src = panel.join("src");
    let idx = panel.join("index.html");
    for pat in ["DATAPLANE", "iptables（默认）", "eBPF（实验）", "只接管本机 IPv4", "eBPF 模式下这些设置不生效"]
    {
        c.check(
            !grep_r(&[&src, &idx], pat, false),
            format!("panel source: no '{pat}'"),
            format!("panel source contains '{pat}'"),
        );
    }
    c.check(!grep_r(&[&src], "iptables", true), "panel source: no iptables option", "panel source mentions iptables");
    if ui.join("index.html").is_file() {
        for pat in ["DATAPLANE=", "iptables（默认）", "eBPF（实验）"] {
            c.check(
                !grep_r(&[&ui], pat, false),
                format!("built panel: no '{pat}'"),
                format!("built panel contains '{pat}'"),
            );
        }
        // every JS file parses (a hand patch of the old compiled bundle broke the whole panel in
        // r8-fix30). node is required in CI (REQUIRE_NODE=1)
        if have("node") {
            let mut files: Vec<_> = std::fs::read_dir(ui.join("assets"))
                .map(|r| {
                    r.filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|p| p.extension().map(|x| x == "js").unwrap_or(false))
                        .collect()
                })
                .unwrap_or_default();
            files.push(ui.join("sw.js"));
            let mut bad = Vec::new();
            for f in files.iter().filter(|f| f.is_file()) {
                let chk =
                    |ty: &str| run_in(Command::new("node").args(["--check", &format!("--input-type={ty}")]), f).rc == 0;
                if !chk("module") && !chk("commonjs") {
                    bad.push(f.strip_prefix(&repo).unwrap().display().to_string());
                }
            }
            c.check(bad.is_empty(), "built panel: every JS file parses", format!("JS syntax error: {bad:?}"));
        } else if env1("REQUIRE_NODE") {
            c.bad("node missing: panel JS syntax check is required");
        } else {
            c.skip("node missing: panel JS syntax check");
        }
        // index.html points at files that exist; no leftover of the old panel (zashboard)
        let html = read(ui.join("index.html"));
        let refs = Regex::new(r#"(src|href)="\./([^"]*)""#).unwrap();
        let miss: Vec<String> =
            refs.captures_iter(&html).map(|m| m[2].to_string()).filter(|r| !ui.join(r).is_file()).collect();
        c.check(
            miss.is_empty(),
            "built panel: index.html references exist",
            format!("index.html references missing: {miss:?}"),
        );
        c.check(
            Regex::new(r"assets/index-[A-Za-z0-9_-]*\.js").unwrap().is_match(&html),
            "built panel: hashed entry script",
            "no hashed entry script in index.html",
        );
        for old in ["registerSW.js", "manifest.webmanifest", "THIRD_PARTY_NOTICES.md"] {
            c.check(!exists(ui.join(old)), format!("built panel: no {old}"), format!("old panel file {old}"));
        }
        let workbox = std::fs::read_dir(&ui).unwrap().filter_map(|e| e.ok()).any(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("workbox-") && n.ends_with(".js")
        });
        c.check(!workbox, "built panel: no workbox", "old workbox file");
        // old installs: the zashboard service worker is replaced by one that clears caches and
        // unregisters
        let sw = read(ui.join("sw.js"));
        c.check(
            sw.contains("unregister()") && sw.contains("caches.delete"),
            "built panel: sw.js removes the old service worker",
            "sw.js missing or not the cleanup worker",
        );
        let kb: u64 = sh(&format!("du -sk '{}' | cut -f1", ui.display())).trim().parse().unwrap_or(99999);
        c.check(kb < 600, format!("built panel: {kb} KB"), format!("{kb} KB (over 600 KB)"));
    } else if env1("REQUIRE_PANEL") {
        c.bad("files/run/ui/index.html missing: the panel was not built (cargo xtask build-panel)");
    } else {
        c.skip("files/run/ui not built (cargo xtask build-panel)");
    }
    // third-party binaries: pinned in tools/bins.lock, not committed; the core is built from
    // source (cargo xtask build-core): tools/core.lock pins the upstream commit and names the
    // version concord.tag carries
    let tag = read(repo.join("files/bin/concord.tag")).trim().to_string();
    let core_lock = read(repo.join("tools/core.lock"));
    let lock_val = |k: &str| {
        core_lock
            .lines()
            .filter(|l| !l.starts_with('#'))
            .find_map(|l| l.strip_prefix(&format!("{k}=")).map(str::to_string))
            .unwrap_or_default()
    };
    c.check(
        lock_val("version") == tag,
        format!("core.lock version matches concord.tag ({tag})"),
        format!("core.lock version {} does not match concord.tag {tag}", lock_val("version")),
    );
    let lock = read(repo.join("tools/bins.lock"));
    for b in ["concord", "curl", "qjs"] {
        c.check(
            git_files(&repo, &format!("files/bin/{b}")).is_empty(),
            format!("files/bin/{b} not committed"),
            "is committed (should come from cargo xtask fetch-bins / build-core)",
        );
        let f = repo.join(format!("files/bin/{b}"));
        if b == "concord" {
            let commit = lock_val("commit");
            c.check(
                commit.len() == 40
                    && commit.bytes().all(|x| x.is_ascii_hexdigit())
                    && !lock.lines().any(|l| l.starts_with("concord|")),
                "core.lock: concord pinned to an upstream commit (not a prebuilt download)",
                "core.lock has no commit, or bins.lock still pins a prebuilt core",
            );
            if f.is_file() {
                let b = std::fs::read(&f).unwrap();
                // ELF64 LE: no PT_INTERP program header (static, as the module runs it)
                let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
                let phoff = u64::from_le_bytes(b[32..40].try_into().unwrap()) as usize;
                let interp = (0..u16_at(56)).any(|i| b[phoff + i * u16_at(54)..][..4] == 3u32.to_le_bytes());
                c.check(&b[..4] == b"\x7fELF" && !interp, "files/bin/concord is a static ELF", "is not a static ELF");
            }
            continue;
        }
        let want = lock
            .lines()
            .find(|l| l.starts_with(&format!("{b}|")))
            .and_then(|l| l.split('|').nth(4))
            .unwrap_or("")
            .to_string();
        c.check(want.len() == 64, format!("bins.lock: {b} pinned"), "no sha256");
        if f.is_file() {
            c.check(
                sha256_hex(&std::fs::read(&f).unwrap()) == want,
                format!("files/bin/{b} matches its pinned sha256"),
                "differs from bins.lock",
            );
        }
    }

    // (JSON strings and the download reasons are concordd's: util::json_str and fetch::why have
    // unit tests; lib.sh is gone)
    // ---- scripts migrated into concordd are gone, and nothing on the device still calls them
    let module = read(repo.join("native/concordd/src/module.rs"));
    for g in [
        "upgrade.sh",
        "fetchicon.sh",
        "profiles.sh",
        "settings.sh",
        "geo.sh",
        "web.sh",
        "concord.sh",
        "ebpf.sh",
        "ebpf-sup.sh",
        "ebpf-diag.sh",
        "apps.sh",
        "lib.sh",
        "ebpf-rules.sh",
    ] {
        if exists(repo.join(format!("files/scripts/{g}"))) {
            c.bad(format!("files/scripts/{g} still shipped"));
        }
        // (concordd install deletes the old copy on the device: module.rs MIGRATED)
        if !module.lines().any(|l| l == format!("    \"{g}\",")) {
            c.bad(format!("{g}: concordd install does not delete the old copy (module.rs MIGRATED)"));
        }
        let mut cmd = Command::new("grep");
        cmd.args(["-rnwF", g]).arg(repo.join("files"));
        for e in ["customize.sh", "service.sh", "action.sh", "uninstall.sh"] {
            cmd.arg(repo.join(e));
        }
        let refs: Vec<String> = run(&mut cmd).out.lines().map(String::from).collect();
        c.check(
            refs.is_empty(),
            format!("{g}: removed, no caller left (concordd does it)"),
            format!("{g} still called: {:?}", &refs[..refs.len().min(3)]),
        );
    }
    c.done();
}
