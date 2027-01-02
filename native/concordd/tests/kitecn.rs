//! kite-cn refresh from the command line (`concordd kitecn update`, kitecn.rs; it replaced
//! `concordd geo update`, tests/geo.rs, MIGRATION.md "b3 geo"): the list is downloaded with the
//! bundled curl (bin/curl, here the host's) from KITE_CN_URL, normalized into
//! run/providers/kite-cn.txt, the core reloaded only when the file changed, and a download that
//! fails or is not a CIDR list keeps the old file (and reloads nothing).
mod common;
use common::*;
use std::process::Command;

/// `n` IPv4 networks starting at 10.<base>.0.0/24
fn list(base: u32, n: u32) -> String {
    (0..n).map(|i| format!("10.{}.{}.0/24\n", base + i / 256, i % 256)).collect()
}

#[test]
fn kitecn() {
    need(&["curl", "flock"]);
    let mut c = Checks::new("kitecn");
    let t = Tmp::new("kitecn");
    let w = t.join("www");
    mkdirs(&w);
    let hp = free_port();
    let _hs = http::static_files(hp, &w);
    write(w.join("ping"), "ok\n");
    assert!(wait_http(&format!("http://127.0.0.1:{hp}/ping"), 50), "server did not start");

    let d = t.join("data");
    for s in ["bin", "run", "scripts"] {
        mkdirs(d.join(s));
    }
    copy(repo().join("files/settings.ini"), d.join("settings.ini"));
    symlink(which("curl").unwrap(), d.join("bin/curl"));
    write(d.join("token"), "tok\n");
    // `concordd service` (the core reload after an update): a stub that records its calls
    let stub = t.join("service-stub");
    stub_with(&stub, "record", &[("STUB_DIR", &t.s()), ("STUB_LABEL", "service")]);
    let calls = t.join("calls");
    let slog = d.join("run/service.log");
    let file = d.join("run/providers/kite-cn.txt");
    let stamp = d.join("run/kite-cn.stamp");
    let url = |name: &str| format!("http://127.0.0.1:{hp}/{name}");
    let kc = |args: &[&str], u: &str| -> Out {
        write(&calls, "");
        write(&slog, "");
        rm(&stamp);
        run(Command::new(concordd())
            .arg("kitecn")
            .args(args)
            .env("CONCORD_DIR", &d)
            .env("CURL_NO_DOH", "1")
            .env("KITE_CN_URL", u)
            .env("CONCORDD_SERVICE_CMD", &stub)
            .env_remove("CONCORD_LOCKED"))
    };
    // no scratch directory (run/kitecn.<pid>) left behind
    let no_scratch = || {
        std::fs::read_dir(d.join("run"))
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with("kitecn."))
    };

    // ---- first download: written, stamped, logged, the core reloaded
    write(w.join("cn.list"), list(0, 1200));
    let o = kc(&["update"], &url("cn.list"));
    c.check(
        o.rc == 0 && o.out.trim_end() == "OK kite-cn 网段已更新（1200 条）",
        "update: OK with the number of networks",
        format!("update: rc={} {}", o.rc, o.both()),
    );
    c.check(read(&file) == list(0, 1200), "update: run/providers/kite-cn.txt written", "update: file differs");
    c.check(mode(&file) == "644", "update: file mode 644", format!("update: mode {}", mode(&file)));
    c.check(!read(&stamp).trim().is_empty(), "update: kite-cn.stamp written", "update: no stamp");
    c.has(&slog, "kite-cn: updated: 1200 networks from 127.0.0.1", "update: service.log names count and host");
    c.check(read(&calls).trim_end() == "service reload", "update: core reloaded", format!("calls: {}", read(&calls)));
    c.check(no_scratch(), "update: no scratch directory left", "update: scratch directory left");

    // ---- same list again: nothing rewritten, no reload, the stamp still moves (next_due)
    let m0 = mtime(&file);
    set_mtime(&file, m0 - 100);
    let o = kc(&["update"], &url("cn.list"));
    c.check(
        o.rc == 0 && o.out.trim_end() == "OK kite-cn 网段已是最新",
        "same list: OK 已是最新",
        format!("same: rc={} {}", o.rc, o.both()),
    );
    c.check(mtime(&file) == m0 - 100, "same list: file not rewritten", "same list: file rewritten");
    c.check(read(&calls).is_empty(), "same list: no reload", format!("same list calls: {}", read(&calls)));
    c.check(!read(&stamp).trim().is_empty(), "same list: stamp written", "same list: no stamp");

    // ---- a changed list with comments, blank lines, repeats and IPv6: normalized, reloaded
    let mut l2 = String::from("# CN networks\n\n");
    l2.push_str(&list(0, 1000));
    l2.push_str("  2400:da00::/32  \n10.0.0.0/24\n2400:da00::/32\n");
    write(w.join("cn2.list"), &l2);
    let o = kc(&["update"], &url("cn2.list"));
    let want = list(0, 1000) + "2400:da00::/32\n";
    c.check(
        o.rc == 0 && o.out.trim_end() == "OK kite-cn 网段已更新（1001 条）",
        "changed list: OK, repeats counted once",
        format!("changed: rc={} {}", o.rc, o.both()),
    );
    c.check(
        read(&file) == want,
        "changed list: comments / blanks dropped, repeats once, spaces trimmed",
        "changed list: file differs",
    );
    c.check(read(&calls).trim_end() == "service reload", "changed list: core reloaded", read(&calls));
    let pend = d.join("run/kite-cn-reload.pending");
    c.check(!exists(&pend), "changed list: reload done, nothing owed", "changed list: reload still owed");

    // ---- 问题 2: a reload still owed (the panel wrote the list but did not get the state lock, or
    // the reload failed) is done by the next update although the list did not change again, instead
    // of answering 已是最新 with the core on the old list (NetProxy runtime_sync_pending)
    write(&pend, "left-by-the-panel\n");
    let o = kc(&["update"], &url("cn2.list"));
    c.check(
        o.rc == 0 && o.out.trim_end() == "OK kite-cn 网段已更新（1001 条）",
        "owed reload: done by the next update of the same list",
        format!("owed: rc={} {}", o.rc, o.both()),
    );
    c.check(read(&calls).trim_end() == "service reload", "owed reload: core reloaded", read(&calls));
    c.check(!exists(&pend), "owed reload: nothing owed after it", "owed reload: marker left");
    // a reload that fails stays owed; the next update (same list) does it
    write(&calls, "");
    let o = run(Command::new(concordd())
        .args(["kitecn", "update"])
        .env("CONCORD_DIR", &d)
        .env("CURL_NO_DOH", "1")
        .env("KITE_CN_URL", url("cn.list"))
        .env("CONCORDD_SERVICE_CMD", which("false").unwrap())
        .env_remove("CONCORD_LOCKED"));
    c.check(
        o.rc == 0 && o.out.trim_end() == "OK kite-cn 网段已更新（1200 条），但核心重新加载失败，稍后自动重试",
        "failed reload: said so",
        format!("failed reload: rc={} {}", o.rc, o.both()),
    );
    c.check(exists(&pend), "failed reload: still owed", "failed reload: marker gone");
    let o = kc(&["update"], &url("cn.list"));
    c.check(
        o.rc == 0
            && o.out.trim_end() == "OK kite-cn 网段已更新（1200 条）"
            && read(&calls).trim_end() == "service reload",
        "failed reload: the next update of the same list reloads",
        format!("after failed reload: rc={} {} calls={}", o.rc, o.both(), read(&calls)),
    );
    c.check(!exists(&pend), "failed reload: nothing owed once reloaded", "failed reload: marker left");
    // back to the changed list for the cases below
    let o = kc(&["update"], &url("cn2.list"));
    c.check(o.rc == 0 && read(&file) == want, "back to the changed list", format!("back: rc={} {}", o.rc, o.both()));

    // ---- 问题 4: one download at a time: while another holds run/kite-cn.lock (the daemon's
    // updater or panel), the terminal's update is refused at once and writes nothing
    // (sh takes the flock on its fd 9 and execs sleep with it: killing that one pid frees it)
    let holder = Bg::spawn(
        Command::new("sh")
            .arg("-c")
            .arg("exec 9>\"$1\"; flock 9; exec sleep 300")
            .arg("sh")
            .arg(d.join("run/kite-cn.lock")),
    );
    let t0 = std::time::Instant::now();
    let mut held = false;
    while !held && elapsed_ms(t0) < 5000 {
        held = run(Command::new("flock").args(["-n"]).arg(d.join("run/kite-cn.lock")).arg("true")).rc != 0;
    }
    let m0 = mtime(&file);
    let o = kc(&["update"], &url("cn.list"));
    c.check(
        held && o.rc == 1 && o.out.trim_end() == "ERROR 正在更新 kite-cn 网段，请稍后再试",
        "second download while one runs: refused",
        format!("busy: held={held} rc={} {}", o.rc, o.both()),
    );
    c.check(
        read(&file) == want && mtime(&file) == m0 && read(&calls).is_empty() && !exists(&pend),
        "second download: nothing written, nothing reloaded",
        "second download touched the list",
    );
    c.check(no_scratch(), "second download: no scratch left", "second download: scratch left");
    drop(holder);

    // ---- bad lists: the old file stays, no reload, the reason in the answer and service.log
    let bad: Vec<(&str, String, &str)> = vec![
        (
            "html",
            "<!doctype html><title>404</title>\n".repeat(1200),
            "不是网段列表（<!doctype html><title>404</title>）",
        ),
        ("short", list(0, 999), "只有 999 个网段，少于 1000"),
        ("prefix", list(0, 1100) + "10.9.9.0/33\n", "不是网段列表（10.9.9.0/33）"),
        ("empty", String::new(), "只有 0 个网段，少于 1000"),
    ];
    for (name, body, why) in &bad {
        write(w.join(format!("{name}.list")), body);
        let o = kc(&["update"], &url(&format!("{name}.list")));
        c.check(
            o.rc == 1 && o.out.trim_end() == format!("ERROR kite-cn 网段更新失败：{why}"),
            format!("bad list {name}: ERROR with the reason"),
            format!("bad {name}: rc={} {}", o.rc, o.both()),
        );
        c.check(read(&file) == want, format!("bad list {name}: old file kept"), format!("bad {name}: file changed"));
        c.check(read(&calls).is_empty(), format!("bad list {name}: no reload"), read(&calls));
        c.check(!exists(&stamp), format!("bad list {name}: no stamp (retried)"), format!("bad {name}: stamped"));
        c.has(&slog, &format!("kite-cn: update failed: {why}"), &format!("bad list {name}: service.log says why"));
        c.check(no_scratch(), format!("bad list {name}: no scratch left"), format!("bad {name}: scratch left"));
    }
    // a download that fails (404 from the server)
    let o = kc(&["update"], &url("missing.list"));
    c.check(
        o.rc == 1 && o.out.starts_with("ERROR kite-cn 网段更新失败：127.0.0.1："),
        "404: ERROR naming the host",
        format!("404: rc={} {}", o.rc, o.both()),
    );
    c.check(read(&file) == want, "404: old file kept", "404: file changed");
    c.check(read(&calls).is_empty(), "404: no reload", read(&calls));
    c.check(no_scratch(), "404: no scratch left", "404: scratch left");
    // an IPv6-only file under the limit is a list too, but the limit holds
    let v6: String = (0..1000).map(|i| format!("2400:{i:x}::/32\n")).collect();
    write(w.join("v6.list"), &v6);
    let o = kc(&["update"], &url("v6.list"));
    c.check(
        o.rc == 0 && read(&file) == v6 && read(&calls).trim_end() == "service reload",
        "IPv6 list taken and reloaded",
        format!("v6: rc={} {}", o.rc, o.both()),
    );

    // ---- usage
    let o = kc(&["bogus"], &url("cn.list"));
    c.check(
        o.rc == 2 && o.err.contains("usage: concordd kitecn update") && read(&calls).is_empty(),
        "usage: unknown subcommand -> rc 2, nothing done",
        format!("usage: rc={} {}", o.rc, o.both()),
    );
    let o = kc(&[], &url("cn.list"));
    c.check(o.rc == 2, "usage: no subcommand -> rc 2", format!("no args: rc={}", o.rc));

    // ---- the state lock: a run under its holder (CONCORD_LOCKED, the panel API's child) does not
    // take it again, and leaves the holder's lock alone
    let hold = Bg::spawn(Command::new("sleep").arg("300"));
    let hp_s = hold.pid().to_string();
    mkdirs(d.join("run/api.lock"));
    write(d.join("run/api.lock/pid"), format!("{hp_s}\n"));
    write(&calls, "");
    let t0 = std::time::Instant::now();
    let o = run(Command::new(concordd())
        .args(["kitecn", "update"])
        .env("CONCORD_DIR", &d)
        .env("CURL_NO_DOH", "1")
        .env("KITE_CN_URL", url("cn.list"))
        .env("CONCORDD_SERVICE_CMD", &stub)
        .env("CONCORD_LOCKED", &hp_s));
    c.check(
        o.rc == 0 && o.out.trim_end() == "OK kite-cn 网段已更新（1200 条）" && elapsed_ms(t0) < 10000,
        "run under the lock holder (CONCORD_LOCKED) does not wait",
        format!("locked: rc={} {}", o.rc, o.both()),
    );
    c.check(
        d.join("run/api.lock").is_dir() && read(d.join("run/api.lock/pid")).trim() == hp_s,
        "holder's lock left alone",
        "lock touched",
    );
    drop(hold);

    c.done();
}
