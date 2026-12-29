//! GeoIP / GeoSite updates (concordd geo update [force]): output line, exit status, which
//! databases changed, the stamp, the reload and service.log, compared with tests/geo/golden.txt
//! (recorded from the old scripts/geo.sh; the same except the usage line).
//! UPDATE_GOLDEN=1 rewrites the golden file from the current binary. (Was tests/geo.sh.)
mod common;
use common::*;
use std::process::Command;

fn mkasset(w: &std::path::Path, name: &str, body: &str) {
    write(w.join(name), body);
    write(w.join(format!("{name}.sha256sum")), format!("{}  {name}\n", sha256_hex(body.as_bytes())));
}

#[test]
fn geo() {
    need(&["curl"]);
    let mut c = Checks::new("geo");
    let t = Tmp::new("geo");
    let w = t.join("www");
    mkdirs(&w);
    mkasset(&w, "country-lite.mmdb", "country v2");
    mkasset(&w, "geosite.dat", "geosite v2");
    mkasset(&w, "geoip.dat", "geoip v2");
    let hp = free_port();
    let _hs = http::static_files(hp, &w);
    assert!(wait_http(&format!("http://127.0.0.1:{hp}/geoip.dat"), 50), "server did not start");

    let d = t.join("data");
    for s in ["bin", "run", "scripts"] {
        mkdirs(d.join(s));
    }
    let ini = d.join("settings.ini");
    copy(repo().join("files/settings.ini"), &ini);
    append(&ini, format!("GEO_BASE_URL=\"http://127.0.0.1:{hp}\"\n"));
    symlink(which("curl").unwrap(), d.join("bin/curl"));
    // `concordd service` (the core reload after an update): a stub that records its calls
    let stub = t.join("service-stub");
    stub_with(&stub, "record", &[("STUB_DIR", &t.s()), ("STUB_LABEL", "service")]);
    write(d.join("token"), "tok\n");
    let geo = |args: &[&str]| -> Command {
        let mut cmd = Command::new(concordd());
        cmd.arg("geo")
            .args(args)
            .env("CONCORD_DIR", &d)
            .env("CURL_NO_DOH", "1")
            .env("CONCORDD_SERVICE_CMD", &stub)
            .env_remove("CONCORD_LOCKED");
        cmd
    };
    let run_dir = d.join("run");
    let stamp_re = Regex::new(r"^\[[^\]]*\] ").unwrap();
    let mut out = String::new();
    let g = |args: &[&str], out: &mut String| {
        write(t.join("calls"), "");
        write(run_dir.join("service.log"), "");
        let o = run(&mut geo(args));
        out.push_str("## geo");
        for a in args {
            out.push_str(&format!(" [{a}]"));
        }
        out.push('\n');
        out.push_str(&format!("rc={}\n", o.rc));
        for l in o.out.lines() {
            out.push_str(&format!("out: {l}\n"));
        }
        for l in o.err.lines() {
            out.push_str(&format!("err: {}\n", stamp_re.replace(l, "")));
        }
        for l in read(t.join("calls")).lines() {
            out.push_str(&format!("call: {l}\n"));
        }
        for l in read(run_dir.join("service.log")).lines() {
            out.push_str(&format!("{}\n", stamp_re.replace(l, "log: ")));
        }
        let st = std::fs::metadata(run_dir.join("geo.stamp")).map(|m| m.len() > 0).unwrap_or(false);
        out.push_str(&format!("stamp: {}\n", if st { "yes" } else { "no" }));
        for f in ["Country.mmdb", "GeoSite.dat", "GeoIP.dat", "geoip.metadb"] {
            let p = run_dir.join(f);
            if p.is_file() {
                out.push_str(&format!("db: {f} {} {}\n", mode(&p), read(&p)));
            }
        }
        let mut left: Vec<String> = std::fs::read_dir(&run_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| {
                n != "service.log"
                    && n != "geo.stamp"
                    && !n.ends_with(".mmdb")
                    && !n.ends_with(".dat")
                    && !n.ends_with(".metadb")
            })
            .collect();
        // (ls sorts by the C locale here)
        left.sort();
        for n in left {
            out.push_str(&format!("left: {n}\n"));
        }
    };

    g(&["update", "force"], &mut out); // nothing to update: no databases yet
    write(run_dir.join("Country.mmdb"), "country v1");
    write(run_dir.join("GeoSite.dat"), "geosite v2");
    chmod(run_dir.join("Country.mmdb"), 0o600);
    rm(run_dir.join("geo.stamp"));
    g(&["update", "force"], &mut out); // Country.mmdb new, GeoSite.dat the same
    g(&["update", "force"], &mut out); // all the same now
    g(&["update"], &mut out); // not due (stamp just written)
    write(run_dir.join("geo.stamp"), "1\n");
    sed_key(&ini, "GEO_AUTO_UPDATE", "0");
    g(&["update"], &mut out); // auto update off
    sed_key(&ini, "GEO_AUTO_UPDATE", "1");
    write(run_dir.join("GeoIP.dat"), "geoip v1");
    write(
        w.join("geosite.dat.sha256sum"),
        "0000000000000000000000000000000000000000000000000000000000000000  geosite.dat\n",
    );
    g(&["update"], &mut out); // due: GeoIP.dat new, GeoSite.dat checksum wrong
    write(run_dir.join("geoip.metadb"), "meta v1");
    g(&["update", "force"], &mut out); // geoip.metadb missing in the release (404)
    g(&["bogus"], &mut out);
    g(&["update", "force", "extra-ignored"], &mut out);

    let norm = out.replace(&format!("127.0.0.1:{hp}"), "HOST");
    let gold = repo().join("tests/geo/golden.txt");
    let runs = read(&gold).lines().filter(|l| l.starts_with("## ")).count();
    golden(
        &mut c,
        &gold,
        &norm,
        &format!("transcript matches the golden ({runs} runs)"),
        "transcript differs from tests/geo/golden.txt",
    );

    // ---- the state lock: an automatic run gives up when it is busy, a run under its holder
    // does not
    write(run_dir.join("geo.stamp"), "1\n");
    let hold = Bg::spawn(Command::new("sleep").arg("300"));
    let hp_s = hold.pid().to_string();
    mkdirs(run_dir.join("api.lock"));
    write(run_dir.join("api.lock/pid"), format!("{hp_s}\n"));
    let o = run(&mut geo(&["update"]));
    c.check(
        o.rc == 75 && o.both().trim_end() == "ERROR busy",
        "automatic run: lock busy -> ERROR busy (75)",
        format!("busy: rc={} {}", o.rc, o.both()),
    );
    write(run_dir.join("geo.stamp"), "1\n");
    let o = run(geo(&["update"]).env("CONCORD_LOCKED", &hp_s));
    c.check(
        o.rc == 1 && o.both().lines().any(|l| l.starts_with("ERROR 更新失败")),
        "run under the lock holder (CONCORD_LOCKED) does not wait",
        format!("locked: rc={} {}", o.rc, o.both()),
    );
    c.check(
        run_dir.join("api.lock").is_dir() && read(run_dir.join("api.lock/pid")).trim() == hp_s,
        "holder's lock left alone",
        "lock touched",
    );
    drop(hold);

    // ---- eBPF direct-cn on: a changed Country.mmdb rewrites run/kited/cn4.txt and cn6.txt before
    // the core reloads; a missing list is written again; with the switch off nothing is written
    rm(run_dir.join("api.lock"));
    for f in ["GeoSite.dat", "GeoIP.dat", "geoip.metadb"] {
        rm(run_dir.join(f));
    }
    let mmdb = std::fs::read(repo().join("files/run/Country.mmdb")).unwrap();
    write(w.join("country-lite.mmdb"), &mmdb);
    write(w.join("country-lite.mmdb.sha256sum"), format!("{}  country-lite.mmdb\n", sha256_hex(&mmdb)));
    write(run_dir.join("Country.mmdb"), "country v1");
    append(&ini, "ebpf_direct_cn=\"1\"\n");
    let kited = run_dir.join("kited");
    let lists = || {
        let l = |f: &str| -> Vec<String> {
            read(kited.join(f)).lines().filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from).collect()
        };
        (l("cn4.txt"), l("cn6.txt"))
    };
    let upd = || {
        write(t.join("calls"), "");
        write(run_dir.join("service.log"), "");
        let o = run(&mut geo(&["update", "force"]));
        (o, read(t.join("calls")), read(run_dir.join("service.log")))
    };
    let (o, calls, log) = upd();
    let (v4, v6) = lists();
    c.check(
        o.rc == 0 && o.out.contains("已更新: Country.mmdb") && calls.contains("service reload"),
        "direct-cn: new Country.mmdb -> updated, core reloaded",
        format!("rc={} {} calls={calls}", o.rc, o.both()),
    );
    c.check(
        v4.len() > 100
            && v6.len() > 100
            && v4.iter().all(|l| l.contains('.') && !l.contains(':') && l.contains('/'))
            && v6.iter().all(|l| l.contains(':') && l.contains('/')),
        "direct-cn: cn4.txt only IPv4 CIDRs, cn6.txt only IPv6 CIDRs",
        format!("{} v4, {} v6: {:?} {:?}", v4.len(), v6.len(), v4.first(), v6.first()),
    );
    c.check(
        log.contains(&format!("cn lists: {} IPv4, {} IPv6", v4.len(), v6.len())),
        "direct-cn: service.log counts the lists",
        log.clone(),
    );
    c.check(
        !v6.iter().any(|l| l.starts_with("::") || l.starts_with("2002:") || l.starts_with("2001::")),
        "direct-cn: no IPv4-mapped / 6to4 / Teredo alias in cn6.txt",
        format!("{:?}", v6.iter().find(|l| l.starts_with("::") || l.starts_with("2002:"))),
    );
    let (o, calls, _) = upd();
    c.check(
        o.rc == 0 && o.out.contains("已是最新") && calls.is_empty() && lists() == (v4.clone(), v6.clone()),
        "direct-cn: same database, lists present -> no rewrite, no reload",
        format!("rc={} {} calls={calls}", o.rc, o.both()),
    );
    rm(kited.join("cn6.txt"));
    let (o, calls, _) = upd();
    c.check(
        o.rc == 0 && calls.contains("service reload") && lists() == (v4.clone(), v6.clone()),
        "direct-cn: a missing list is written again and the core reloads",
        format!("rc={} {} calls={calls}", o.rc, o.both()),
    );
    let names = |d: &std::path::Path| {
        let mut n: Vec<String> =
            std::fs::read_dir(d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        n.sort();
        n
    };
    c.check(
        names(&kited) == ["cn4.txt", "cn6.txt"],
        "direct-cn: no temporary files left in run/kited",
        format!("{:?}", names(&kited)),
    );
    sed_key(&ini, "ebpf_direct_cn", "0");
    rm(&kited);
    write(run_dir.join("Country.mmdb"), "country v1");
    let (o, calls, _) = upd();
    c.check(
        o.rc == 0 && o.out.contains("已更新: Country.mmdb") && calls.contains("service reload") && !kited.exists(),
        "direct-cn off: the database is updated, no lists written",
        format!("rc={} {} calls={calls} kited={}", o.rc, o.both(), kited.exists()),
    );
    c.done();
}
