//! Subscription / profile store (concordd profile ...): every command with its input, exit
//! status, stdout, stderr and the resulting profiles/ tree, compared with
//! tests/profile/golden.txt. The golden transcript was recorded from the old scripts/profiles.sh
//! (r8-fix32); the new implementation matches it except where the behaviour changed on purpose
//! (see CHANGELOG): the download failure reasons (curl's reason in words instead of wget's text:
//! add-url E, put-script missing.js, update-all), no grep noise on stderr from groups, and the
//! usage line. UPDATE_GOLDEN=1 rewrites the golden file from the current binary.
//! Plus checks the transcript cannot show: size limit, UA, no address in errors, privilege drop.
//! (Was tests/profile.sh.)
mod common;
use common::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

struct P {
    t: Tmp,
    d: PathBuf,
    input: Option<PathBuf>,
    out: String,
    tree_old: String,
}

fn cksum(p: &Path) -> String {
    run(Command::new("cksum").arg(p)).out.split_whitespace().next().unwrap_or("").to_string()
}

impl P {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(concordd());
        cmd.arg("profile")
            .args(args)
            .env("CONCORD_DIR", &self.d)
            .env("CURL_NO_DOH", "1")
            .env("CONCORD_JS_TMP", self.t.join("js"))
            .env("PROFILE_NO_DROP", "1");
        cmd
    }
    fn inp(&mut self, s: &str) {
        let p = self.t.join("in");
        write(&p, format!("{s}\n"));
        self.input = Some(p);
    }
    fn tree(&self) -> String {
        let pd = self.d.join("profiles");
        if !pd.is_dir() {
            return "tree: (none)\n".into();
        }
        let order = read(pd.join("order"));
        let mut s = format!(
            "tree: order={} current={}\n",
            order.lines().map(|l| format!("{l} ")).collect::<String>(),
            read(pd.join("current")).trim_end_matches('\n')
        );
        // in list order (the ids are random, so not in directory order)
        let mut ids: Vec<String> = order.lines().map(String::from).collect();
        let mut ls: Vec<String> =
            std::fs::read_dir(&pd).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        ls.sort();
        for i in ls {
            if !ids.contains(&i) {
                ids.push(i);
            }
        }
        let mut seen = Vec::new();
        for id in ids {
            if seen.contains(&id) {
                continue;
            }
            seen.push(id.clone());
            let dir = pd.join(&id);
            if !dir.is_dir() {
                continue;
            }
            s.push_str(&format!("tree: {id}/ {}\n", mode(&dir)));
            let mut files: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            files.sort();
            for n in files {
                let f = dir.join(&n);
                match n.as_str() {
                    "meta" | "url" | "script_url" | "rules" => {
                        for l in read(&f).lines() {
                            s.push_str(&format!("tree:   {n}: {l}\n"));
                        }
                    }
                    _ => s.push_str(&format!("tree:   {n} {} {}\n", mode(&f), cksum(&f))),
                }
            }
        }
        s
    }
    /// one command, stdin from the input file or empty; appends its record to the transcript
    fn p(&mut self, args: &[&str]) {
        let mut cmd = self.cmd(args);
        let o = match self.input.take() {
            Some(i) => run_in(&mut cmd, &i),
            None => run(&mut cmd),
        };
        let mut r = String::from("## profile");
        for a in args {
            r.push_str(&format!(" [{a}]"));
        }
        r.push_str(&format!("\nrc={}\n", o.rc));
        for l in o.out.lines() {
            r.push_str(&format!("out: {l}\n"));
        }
        for l in o.err.lines() {
            r.push_str(&format!("err: {l}\n"));
        }
        // (unchanged) ignores the clock: a timestamp rewritten in the same state is no change
        let new = self.tree();
        let ts = Regex::new(r"[0-9]{10}").unwrap();
        if ts.replace_all(new.trim_end(), "T") == ts.replace_all(self.tree_old.trim_end(), "T") {
            r.push_str("tree: (unchanged)\n");
        } else {
            r.push_str(&new);
        }
        self.tree_old = new;
        self.out.push_str(&r);
    }
    fn nth_id(&self, n: usize) -> String {
        read(self.d.join("profiles/order")).lines().nth(n).unwrap_or("").to_string()
    }
}

/// normalise: random ids, the server's port, timestamps of this run
fn normalize(t: &str, port: u16) -> String {
    let mut ids: HashMap<String, String> = HashMap::new();
    let t = Regex::new(r"\bp[0-9a-f]{8}\b")
        .unwrap()
        .replace_all(t, |m: &regex::Captures| {
            let n = ids.len() + 1;
            ids.entry(m[0].to_string()).or_insert_with(|| format!("P{n}")).clone()
        })
        .into_owned();
    let t = t.replace(&format!("127.0.0.1:{port}"), "HOST");
    let n = now();
    Regex::new(r"\b1[0-9]{9}\b")
        .unwrap()
        .replace_all(&t, |m: &regex::Captures| {
            let v: i64 = m[0].parse().unwrap();
            if (v - n).abs() < 3600 {
                "NOW".to_string()
            } else {
                m[0].to_string()
            }
        })
        .into_owned()
}

#[test]
fn profile() {
    need(&["curl", "cksum"]);
    let mut c = Checks::new("profile");
    let t = Tmp::new("profile");
    let f = repo().join("tests/profile");
    let hp = free_port();
    // the subscription server (common/doubles.rs, was tests/profile/server.py)
    doubles::subscription_server(hp, &f);
    let h = format!("http://127.0.0.1:{hp}");
    assert!(wait_http(&format!("{h}/sub.yaml"), 50), "server did not start");

    // module dir: settings, bin/curl = the host's curl (no DoH, no CA needed for http), no gidrun
    let d = t.join("data");
    for s in ["bin", "run", "scripts"] {
        mkdirs(d.join(s));
    }
    mkdirs(t.join("js"));
    copy(repo().join("files/settings.ini"), d.join("settings.ini"));
    copy(repo().join("files/scripts/profile.default.yaml"), d.join("scripts/profile.default.yaml"));
    symlink(which("curl").unwrap(), d.join("bin/curl"));
    write(d.join("token"), "tok\n");
    let mut p = P { t, d: d.clone(), input: None, out: String::new(), tree_old: String::new() };
    let fx = |n: &str| f.join(n);

    p.p(&["list"]);
    p.inp(&format!("{h}/sub.yaml?token=s3cret"));
    p.p(&["add-url", "", "nodes"]);
    p.inp(&format!("{h}/bom.yaml"));
    p.p(&["add-url", "Mine", "full"]);
    p.inp(&format!("{h}/b64"));
    p.p(&["add-url", "B", "full"]);
    p.inp(&format!("{h}/empty"));
    p.p(&["add-url", "E", "full"]);
    p.inp("ftp://x.example/a");
    p.p(&["add-url", "C", "full"]);
    p.inp(&format!("{h}/a b"));
    p.p(&["add-url", "C", "full"]);
    p.inp(&format!("{h}/sub.yaml"));
    p.p(&["add-url", "D", "weird"]);
    p.input = Some(fx("pasted.yaml"));
    p.p(&["add-yaml", "", "nodes"]);
    p.input = Some(fx("notprofile.yaml"));
    p.p(&["add-yaml", "X", "full"]);
    p.p(&["list"]);
    let (id1, id2, id3) = (p.nth_id(0), p.nth_id(1), p.nth_id(2));
    p.p(&["set", &id1, "name", " new\\na me "]);
    p.p(&["set", &id1, "name", ""]);
    p.p(&["set", &id1, "mode", "full"]);
    p.p(&["set", &id1, "mode", "weird"]);
    p.p(&["set", &id1, "interval", "12h"]);
    p.p(&["set", &id1, "interval", "99999"]);
    p.p(&["set", &id1, "color", "red"]);
    p.p(&["set", "zz", "name", "x"]);
    p.inp(&format!("{h}/sub2.yaml"));
    p.p(&["set-url", &id1]);
    p.inp("nope");
    p.p(&["set-url", &id1]);
    p.p(&["get-url", &id1]);
    p.p(&["update", &id1]);
    p.p(&["update", &id3]);
    p.p(&["update", "zz"]);
    p.p(&["update", "../x"]);
    p.p(&["get-yaml", &id2]);
    p.input = Some(fx("notprofile.yaml"));
    p.p(&["put-yaml", &id2]);
    p.input = Some(fx("pasted.yaml"));
    p.p(&["put-yaml", &id2]);
    let i = p.t.join("in");
    write(
        &i,
        "DOMAIN,x.example,DIRECT\n# comment\njunk\n  IP-CIDR,192.0.2.0/24,REJECT,no-resolve  \r\n\nMATCH,PROXY\n",
    );
    p.input = Some(i);
    p.p(&["put-rules", &id2]);
    p.p(&["rules", &id2]);
    p.input = Some(fx("script.js"));
    p.p(&["put-script", &id2, ""]);
    p.p(&["get-script", &id2]);
    p.p(&["put-script", &id2, ""]);
    p.p(&["put-script", &id1, &format!("{h}/script.js")]);
    p.p(&["get-script-url", &id1]);
    p.p(&["get-script", &id1]);
    p.p(&["put-script", &id1, &format!("{h}/missing.js")]);
    p.p(&["put-script", &id1, "ftp://x.example/s.js"]);
    p.p(&["update", &id1]);
    p.p(&["groups", &id1]);
    p.p(&["groups", &id3]);
    p.p(&["groups", "zz"]);
    p.p(&["select", &id3]);
    p.p(&["select", "zz"]);
    p.inp(&format!("{h}/missing.yaml"));
    p.p(&["set-url", &id2]);
    p.p(&["update-all"]);
    p.p(&["delete", &id3]);
    p.p(&["delete", "zz"]);
    p.p(&["list"]);
    p.p(&["delete", &id1]);
    p.p(&["delete", &id2]);
    p.p(&["list"]);
    p.p(&["bogus"]);
    // r7 -> r8: SUB_URL in settings.ini becomes the "默认订阅" profile, reusing the downloaded
    // provider
    rm(d.join("profiles"));
    mkdirs(d.join("run/providers"));
    copy(fx("sub.yaml"), d.join("run/providers/sub.yaml"));
    set_mtime(d.join("run/providers/sub.yaml"), 1767323045); // 2026-01-02 03:04:05 UTC
    let ini = d.join("settings.ini");
    let keep = read(&ini);
    sed_key(&ini, "SUB_URL", &format!("\"{h}/sub.yaml\""));
    p.p(&["migrate"]);
    p.p(&["migrate"]);
    write(&ini, keep);

    let norm = normalize(&p.out, hp);
    let gold = f.join("golden.txt");
    let n = read(&gold).lines().filter(|l| l.starts_with("## ")).count();
    golden(
        &mut c,
        &gold,
        &norm,
        &format!("transcript matches the golden ({n} commands)"),
        "transcript differs from tests/profile/golden.txt",
    );

    // ---- beyond the transcript
    rm(d.join("profiles"));
    mkdirs(d.join("profiles"));
    // the address never appears in an error
    p.inp(&format!("{h}/missing.yaml?token=s3cret"));
    let o = run_in(&mut p.cmd(&["add-url", "L", "full"]), &p.t.join("in"));
    c.check(
        !o.err.contains("s3cret"),
        format!("download error without the address ({})", o.err.trim_end()),
        format!("error shows the address: {}", o.err),
    );
    // more than 20 MB is refused, nothing kept
    p.inp(&format!("{h}/big"));
    let o = run_in(&mut p.cmd(&["add-url", "Big", "full"]), &p.t.join("in"));
    c.check(
        o.rc == 1 && o.err.contains("超过"),
        "subscription over 20 MB refused",
        format!("big: rc={} {}", o.rc, o.err),
    );
    let left = std::fs::read_dir(d.join("profiles"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with('p'))
        .count();
    c.check(left == 0, "nothing kept from a refused download", format!("left {left} profile dirs"));
    let scratch = std::fs::read_dir(p.t.join("js")).map(|r| r.count()).unwrap_or(0);
    c.check(scratch == 0, "worker scratch removed", format!("scratch left: {scratch}"));
    // SUB_UA reaches the server
    sed_key(&ini, "SUB_UA", "test-agent/1.0");
    p.inp(&format!("{h}/ua"));
    let o = run_in(&mut p.cmd(&["add-url", "U", "full"]), &p.t.join("in"));
    let id = o.out.trim().to_string();
    let cfg = read(d.join("profiles").join(&id).join("config.yaml"));
    c.check(
        !id.is_empty() && cfg.contains("ua=test-agent/1.0"),
        "SUB_UA sent as User-Agent",
        format!("UA: {cfg} {}", o.err),
    );
    // the download and the content checks run in a worker that drops root; without root and
    // without the test switch it refuses instead of running as the caller
    if unsafe_uid() != 0 {
        p.inp(&format!("{h}/sub.yaml"));
        let o = run_in(p.cmd(&["add-url", "R", "full"]).env("PROFILE_NO_DROP", ""), &p.t.join("in"));
        c.check(
            o.rc == 1 && o.err.contains("无法降权"),
            "not root: refuses to download (no privilege drop possible)",
            format!("no-drop: rc={} {}", o.rc, o.err),
        );
    } else {
        c.skip("running as root: privilege drop test needs a non-root run");
    }
    c.done();
}

fn unsafe_uid() -> u32 {
    run(Command::new("id").arg("-u")).out.trim().parse().unwrap_or(0)
}
