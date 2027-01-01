//! scripts/settings.def is the single definition of the settings (built into concordd):
//! settings.ini defaults, migration of an installed settings.ini, reserved ranges for concordd
//! ebpf / kited. `concordd settings ...` replaced scripts/settings.sh; tests/settings/*.ini are
//! installed files of past versions, *.out / *.log what the old settings.sh made of them.
//! (Was tests/settings.sh.)
mod common;
use common::*;
use std::process::Command;

fn s(args: &[&str]) -> Out {
    run(Command::new(concordd()).arg("settings").args(args))
}

fn sources(file: &std::path::Path) -> bool {
    run(Command::new("sh").arg("-c").arg(". \"$1\"").arg("sh").arg(file)).rc == 0
}

#[test]
fn settings() {
    let mut c = Checks::new("settings");
    let t = Tmp::new("set");
    let repo = repo();
    let ini = t.join("ini");
    write(&ini, s(&["ini"]).out);
    let shipped = read(repo.join("files/settings.ini"));
    c.check(
        read(&ini) == shipped,
        "files/settings.ini is generated from settings.def",
        "differs from 'concordd settings ini' (regenerate it)",
    );
    c.check(sources(&ini), "generated settings.ini is valid sh", "");
    c.not(&ini, "^DATAPLANE", "settings.ini: no DATAPLANE");
    let schema = s(&["schema"]).out.trim().to_string();
    c.check(schema.parse::<u32>().unwrap_or(0) >= 2, format!("schema version {schema}"), "");
    let dns = s(&["default", "DNS_UPSTREAMS"]).out;
    c.check(dns.trim_end() == "223.5.5.5 119.29.29.29 1.12.12.12", "default DNS_UPSTREAMS", &dns);
    let r4 = format!(" {} ", s(&["list", "RESERVED4"]).out.trim_end());
    c.check(r4.contains(" 192.168.0.0/16 "), "RESERVED4 list", &r4);
    let r6 = format!(" {} ", s(&["list", "RESERVED6"]).out.trim_end());
    c.check(r6.contains(" fe80::/10 ff00::/8 "), "RESERVED6 list", &r6);
    // every key line has a known type and flags; editable ones get a type the API validates
    let ty = Regex::new(
        r"^(bool|int:[0-9]+:[0-9]+(:.*)?|enum:[A-Za-z0-9_/-]+|port|hex|str|ifaces|packages|ipv4list|ua|fake6|ssids|ints|ifnames|networks|marks|cidrs|ports|portranges|macs)$",
    )
    .unwrap();
    let fl = Regex::new(r"^(-|(edit|ro|dp|regen|upd|restart)(,(edit|ro|dp|regen|upd|restart))*)$").unwrap();
    let mut lint = Vec::new();
    for l in read(repo.join("files/scripts/settings.def")).lines() {
        if l.starts_with('#') || l.starts_with('@') || l.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split(" | ").collect();
        if f.len() < 4 {
            lint.push(format!("bad line: {l}"));
            continue;
        }
        if !ty.is_match(f[1]) {
            lint.push(format!("bad type: {} {}", f[0], f[1]));
        }
        if !fl.is_match(f[2]) {
            lint.push(format!("bad flags: {} {}", f[0], f[2]));
        }
    }
    c.check(lint.is_empty(), "settings.def lint", lint.join("; "));

    // migration of an r8-fix28 style settings.ini: DATAPLANE + its comments dropped, DNS_PORT
    // 1053, missing keys added with their comments, user values kept, second run changes nothing
    let old = t.join("old.ini");
    write(&old, "# old settings\nSUB_URL=\"\"\nAUTO_START=0\n# Data plane:\n#   iptables = old\nDATAPLANE=iptables\nDNS_PORT=1053\nSUB_UA=\"my-ua\"\nHOTSPOT_IFACES=\"ap+ wlan9\"\n");
    let log = t.join("log");
    write(&log, s(&["migrate", old.to_str().unwrap()]).out);
    c.has(&log, "DATAPLANE removed", "migrate: DATAPLANE dropped");
    c.not(&old, "DATAPLANE\\|iptables = old", "migrate: DATAPLANE and its comment lines gone");
    c.has(&old, "^DNS_PORT=1153$", "migrate: DNS_PORT 1053 -> 1153");
    c.has(
        &old,
        "^EBPF_LOCAL_DNS_MODE=\"hijack\"$",
        "migrate: missing DNS_HIJACK on an old install = 1 (r5 rule) -> EBPF_LOCAL_DNS_MODE=hijack",
    );
    c.has(
        &old,
        "^EBPF_SHARED_DNS_MODE=\"hijack\"$",
        "migrate: missing DNS_HIJACK on an old install = 1 (r5 rule) -> EBPF_SHARED_DNS_MODE=hijack",
    );
    c.not(&old, "^DNS_HIJACK=", "migrate: DNS_HIJACK renamed away");
    c.has(&old, "^AUTO_START=0$", "migrate: user value kept");
    c.has(&old, "^SUB_UA=\"my-ua\"$", "migrate: user UA kept");
    // HOTSPOT_IFACES is renamed by schema 6 to EBPF_SHARED_INTERFACE: the user's exact name kept,
    // the wildcard expanded to exact names (docs/settings-schema-6.md §3)
    c.has(
        &old,
        "^EBPF_SHARED_INTERFACE=\"[^\"+]*wlan9[^\"+]*\"$",
        "migrate: user ifaces kept (as EBPF_SHARED_INTERFACE)",
    );
    c.not(&old, "^HOTSPOT_IFACES=", "migrate: HOTSPOT_IFACES renamed away");
    c.has(&old, "^REV_KEEP=10$", "migrate: missing key added with its default");
    c.has(&old, "^EBPF_TC_PRIORITY=1$", "migrate: eBPF keys added");
    c.has(&old, "experimental (needs EBPF_LOCAL_IPV6=1)", "migrate: added key comes with its comment");
    // WIFI_DIRECT_SSIDS: the comment names the single-quote form for names with spaces (F2-3), in
    // the shipped settings.ini and in what migration adds from settings.def
    c.has(
        &repo.join("files/settings.ini"),
        "between single quotes: Home 'My Cafe 5G'",
        "settings.ini: WIFI_DIRECT_SSIDS comment names the quoted form",
    );
    c.has(&old, "between single quotes: Home 'My Cafe 5G'", "migrate: WIFI_DIRECT_SSIDS comment names the quoted form");
    c.has(&old, &format!("^SETTINGS_SCHEMA={schema}$"), "migrate: schema recorded");
    let n = count(&old, "^[A-Z_]*=");
    let m = count(&ini, "^[A-Z_]*=");
    c.check(n == m, format!("migrate: same keys as a fresh settings.ini ({n})"), format!("{n} keys, fresh has {m}"));
    let again = t.join("again.ini");
    copy(&old, &again);
    let o2 = s(&["migrate", again.to_str().unwrap()]).out;
    c.check(o2.is_empty(), "migrate: idempotent", format!("second run changed: {o2}"));
    c.check(read(&old) == read(&again), "migrate: second run leaves the file alone", "second run rewrote the file");
    let fresh = t.join("fresh.ini");
    copy(&ini, &fresh);
    let o3 = s(&["migrate", fresh.to_str().unwrap()]).out;
    c.check(o3.is_empty(), "migrate: fresh settings.ini needs nothing", format!("fresh file changed: {o3}"));
    c.check(sources(&old), "migrated file is valid sh", "");

    // r8-fix31 (schema 3): FAKE6_PREFER added with its default (ipv4 = ULA fake address); a
    // FAKE6 line written by hand is kept; the change of the fake address is reported for
    // IPV6_FAKE=1
    c.has(&old, "^FAKE6_PREFER=\"ipv4\"$", "migrate: FAKE6_PREFER added (ipv4)");
    c.has(&old, "^FAKE6=\"\"$", "migrate: FAKE6 added empty (FAKE6_PREFER decides)");
    c.has(&old, "RFC 6724", "migrate: FAKE6_PREFER comes with its comment");
    let v2 = t.join("v2.ini");
    write(&v2, "IPV6_TPROXY=1\nIPV6_FAKE=1\nFAKE6=fd12:3456::1\nSETTINGS_SCHEMA=2\n");
    let log4 = t.join("log4");
    write(&log4, s(&["migrate", v2.to_str().unwrap()]).out);
    c.has(&v2, "^FAKE6=fd12:3456::1$", "migrate 2->3: user's FAKE6 kept");
    c.check(count(&v2, "^FAKE6=") == 1, "migrate 2->3: no second FAKE6 line", "FAKE6 twice");
    c.has(&log4, "your own FAKE6 address is kept", "migrate 2->3: says the own address stays");
    let v2b = t.join("v2b.ini");
    write(&v2b, "IPV6_FAKE=1\nSETTINGS_SCHEMA=2\n");
    let log5 = t.join("log5");
    write(&log5, s(&["migrate", v2b.to_str().unwrap()]).out);
    c.has(
        &log5,
        "fd00:c0c0::1 (FAKE6_PREFER=ipv4",
        "migrate 2->3: IPV6_FAKE=1 install told about the new default address",
    );
    c.has(&v2b, "^FAKE6_PREFER=\"ipv4\"$", "migrate 2->3: existing install gets the default ipv4");
    let v2c = t.join("v2c.ini");
    write(&v2c, "IPV6_FAKE=0\nSETTINGS_SCHEMA=2\n");
    let log6 = t.join("log6");
    write(&log6, s(&["migrate", v2c.to_str().unwrap()]).out);
    c.not(&log6, "IPV6_FAKE:", "migrate 2->3: nothing said when IPV6_FAKE is off");
    c.check(s(&["default", "FAKE6_PREFER"]).out.trim_end() == "ipv4", "default FAKE6_PREFER=ipv4", "");

    // schema 4/5 EBPF_DIRECT_CN (0 off / 1 strict / 2 loose) is renamed by schema 6 to
    // EBPF_LOCAL_BYPASS_CN / EBPF_SHARED_BYPASS_CN (1 / 2 -> 1, anything else -> 0); a fresh
    // install has the new keys at their settings.def default (1) and no EBPF_DIRECT_CN line
    c.check(s(&["default", "EBPF_LOCAL_BYPASS_CN"]).out.trim_end() == "1", "default EBPF_LOCAL_BYPASS_CN=1", "");
    c.check(s(&["default", "EBPF_SHARED_BYPASS_CN"]).out.trim_end() == "1", "default EBPF_SHARED_BYPASS_CN=1", "");
    c.has(&ini, "^EBPF_LOCAL_BYPASS_CN=1$", "settings.ini: EBPF_LOCAL_BYPASS_CN=1");
    c.has(&ini, "^EBPF_SHARED_BYPASS_CN=1$", "settings.ini: EBPF_SHARED_BYPASS_CN=1");
    c.not(&ini, "^EBPF_DIRECT_CN=", "settings.ini: no EBPF_DIRECT_CN");
    c.not(&old, "^EBPF_DIRECT_CN=", "migrate: no EBPF_DIRECT_CN after schema 6");
    c.has(&old, "^EBPF_LOCAL_BYPASS_CN=", "migrate: EBPF_LOCAL_BYPASS_CN added");
    c.has(&old, "^EBPF_SHARED_BYPASS_CN=", "migrate: EBPF_SHARED_BYPASS_CN added");
    c.check(schema.parse::<u32>().unwrap_or(0) >= 6, "schema 6+ (renamed eBPF keys)", format!("schema {schema}"));
    let cn = t.join("cn.ini");
    for (old_v, new_v) in [("1", "1"), ("2", "1"), ("yes", "0"), ("0", "0")] {
        write(&cn, format!("SETTINGS_SCHEMA=4\nEBPF_DIRECT_CN={old_v}\n"));
        let cn_log = s(&["migrate", cn.to_str().unwrap()]).out;
        for k in ["EBPF_LOCAL_BYPASS_CN", "EBPF_SHARED_BYPASS_CN"] {
            c.has(
                &cn,
                &format!("^{k}=\"\\?{new_v}\"\\?$"),
                &format!("migrate 4 -> 6: EBPF_DIRECT_CN={old_v} -> {k}={new_v}"),
            );
        }
        c.not(&cn, "^EBPF_DIRECT_CN=", &format!("migrate 4 -> 6: EBPF_DIRECT_CN={old_v} line gone"));
        c.check(
            cn_log.contains("EBPF_DIRECT_CN"),
            format!("migrate 4 -> 6: log names EBPF_DIRECT_CN={old_v}"),
            &cn_log,
        );
    }
    // WIFI_DIRECT_SSIDS is renamed by schema 6 to WIFI_BLACKLIST (as it is), WIFI_POLICY_ENABLED=1
    // when it was not empty; fresh install: empty blacklist, policy off
    c.check(s(&["default", "WIFI_BLACKLIST"]).out.trim_end().is_empty(), "default WIFI_BLACKLIST empty", "");
    c.has(&ini, "^WIFI_BLACKLIST=\"\"$", "settings.ini: WIFI_BLACKLIST=\"\"");
    c.has(&ini, "^WIFI_POLICY_ENABLED=0$", "settings.ini: WIFI_POLICY_ENABLED=0");
    c.not(&ini, "^WIFI_DIRECT_SSIDS=", "settings.ini: no WIFI_DIRECT_SSIDS");
    c.has(&old, "^WIFI_BLACKLIST=\"\"$", "migrate: WIFI_BLACKLIST added empty");
    c.has(&old, "switches to direct mode", "migrate: Wi-Fi policy comes with its comment");
    c.not(&old, "^WIFI_DIRECT_SSIDS=", "migrate: no WIFI_DIRECT_SSIDS");
    let vw = t.join("vw.ini");
    write(&vw, "WIFI_DIRECT_SSIDS=\"Home Office-5G\"\nSETTINGS_SCHEMA=4\n");
    let _ = s(&["migrate", vw.to_str().unwrap()]);
    c.has(&vw, "^WIFI_BLACKLIST=\"Home Office-5G\"$", "migrate: the user's WIFI_DIRECT_SSIDS kept as WIFI_BLACKLIST");
    c.has(&vw, "^WIFI_POLICY_ENABLED=\"\\?1\"\\?$", "migrate: a non-empty WIFI_DIRECT_SSIDS turns the policy on");
    c.not(&vw, "^WIFI_DIRECT_SSIDS=", "migrate: WIFI_DIRECT_SSIDS line gone");
    // EBPF_LOCAL_PLANE (tc / cgroup) is renamed by schema 6 to EBPF_LOCAL_DATA_PLANE
    // (tc -> socket_assign, cgroup -> cgroup); a value the user set is carried over once
    c.check(
        s(&["default", "EBPF_LOCAL_DATA_PLANE"]).out.trim_end() == "socket_assign",
        "default EBPF_LOCAL_DATA_PLANE=socket_assign",
        "",
    );
    c.has(&ini, "^EBPF_LOCAL_DATA_PLANE=\"socket_assign\"$", "settings.ini: EBPF_LOCAL_DATA_PLANE=\"socket_assign\"");
    c.not(&ini, "^EBPF_LOCAL_PLANE=", "settings.ini: no EBPF_LOCAL_PLANE");
    c.has(&old, "^EBPF_LOCAL_DATA_PLANE=\"socket_assign\"$", "migrate: EBPF_LOCAL_DATA_PLANE added as socket_assign");
    c.has(&old, "cgroup v2 socket hooks", "migrate: EBPF_LOCAL_DATA_PLANE comes with its comment");
    let vl = t.join("vl.ini");
    write(&vl, "EBPF_LOCAL_PLANE=\"cgroup\"\nSETTINGS_SCHEMA=4\n");
    let _ = s(&["migrate", vl.to_str().unwrap()]);
    c.has(
        &vl,
        "^EBPF_LOCAL_DATA_PLANE=\"cgroup\"$",
        "migrate: the user's EBPF_LOCAL_PLANE=cgroup kept as EBPF_LOCAL_DATA_PLANE",
    );
    c.check(count(&vl, "^EBPF_LOCAL_DATA_PLANE=") == 1, "migrate: no second EBPF_LOCAL_DATA_PLANE line", "twice");
    c.not(&vl, "^EBPF_LOCAL_PLANE=", "migrate: EBPF_LOCAL_PLANE line gone");
    let v3 = t.join("v3.ini");
    write(&v3, "EBPF_DIRECT_CN=1\nSETTINGS_SCHEMA=3\n");
    let log7 = t.join("log7");
    write(&log7, s(&["migrate", v3.to_str().unwrap()]).out);
    c.has(
        &v3,
        "^EBPF_LOCAL_BYPASS_CN=\"\\?1\"\\?$",
        "migrate 3->6: user's EBPF_DIRECT_CN=1 kept as EBPF_LOCAL_BYPASS_CN=1",
    );
    c.check(count(&v3, "^EBPF_LOCAL_BYPASS_CN=") == 1, "migrate 3->6: no second EBPF_LOCAL_BYPASS_CN line", "twice");
    c.not(&v3, "^EBPF_DIRECT_CN=", "migrate 3->6: EBPF_DIRECT_CN line gone");
    c.has(&log7, "^schema 3 -> [4-9]$", "migrate 3->4: schema step logged");
    c.not(&log7, "EBPF_DIRECT_CN added", "migrate 3->4: nothing added for a key already there");
    let v3b = t.join("v3b.ini");
    write(&v3b, "SETTINGS_SCHEMA=3\n");
    let log8 = t.join("log8");
    write(&log8, s(&["migrate", v3b.to_str().unwrap()]).out);
    // schema 6 renames EBPF_DIRECT_CN in the same run, so the key schema 4 added is reported as the
    // rename of an unset EBPF_DIRECT_CN at its old default
    c.has(
        &log8,
        "^EBPF_LOCAL_BYPASS_CN=0 (EBPF_DIRECT_CN unset",
        "migrate 3->6: EBPF_DIRECT_CN added to a schema 3 install, renamed at its default",
    );
    c.has(
        &v3b,
        "^EBPF_LOCAL_BYPASS_CN=\"\\?0\"\\?$",
        "migrate 3->6: EBPF_DIRECT_CN added off, then renamed to EBPF_LOCAL_BYPASS_CN=0",
    );
    c.not(&v3b, "^EBPF_DIRECT_CN=", "migrate 3->6: no EBPF_DIRECT_CN left");

    // migration samples: installed settings.ini files of past versions, migrated exactly as the
    // old settings.sh did (file byte for byte, output lines, exit status), and a second run
    // changes nothing
    let dir = repo.join("tests/settings");
    let mut samples: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "ini").unwrap_or(false))
        .collect();
    samples.sort();
    assert!(samples.len() >= 10, "migration samples missing");
    let si = t.join("s.ini");
    for f in samples {
        let n = f.file_stem().unwrap().to_string_lossy().into_owned();
        copy(&f, &si);
        let o = s(&["migrate", si.to_str().unwrap()]);
        // (the old driver: `> s.log 2>&1; echo rc=$?`)
        let got_log = format!("{}{}rc={}\n", o.out, o.err, o.rc);
        let want_out = read(dir.join(format!("{n}.out")));
        let want_log = read(dir.join(format!("{n}.log")));
        c.check(
            read(&si) == want_out && got_log == want_log,
            format!("migrate sample {n}: same file and output as settings.sh"),
            format!("file same: {}, log: {got_log:?} want {want_log:?}", read(&si) == want_out),
        );
        let o2 = s(&["migrate", si.to_str().unwrap()]);
        let b2 = o2.both();
        if !b2.is_empty() {
            c.bad(format!("migrate sample {n}: second run: {b2}"))
        } else {
            c.check(read(&si) == want_out, format!("migrate sample {n}: idempotent"), "second run rewrote the file")
        }
    }
    let o = s(&["migrate", t.join("nonexistent.ini").to_str().unwrap()]);
    c.check(
        o.rc == 1 && o.out.is_empty() && o.err.contains("missing"),
        "migrate: missing file -> exit 1, nothing on stdout",
        format!("rc={} {}", o.rc, o.both()),
    );
    let o = s(&["bogus"]);
    c.check(
        o.rc == 2 && o.err.lines().any(|l| l.starts_with("usage: concordd settings ")),
        "unknown command -> usage, exit 2",
        format!("rc={}", o.rc),
    );
    c.check(
        s(&["default", "NO_SUCH_KEY"]).out.trim().is_empty() && s(&["list", "NO_SUCH_LIST"]).out.trim().is_empty(),
        "unknown key / list: empty",
        "printed something",
    );

    // consumers read the definition instead of their own copies; settings.sh is gone
    c.check(
        !exists(repo.join("files/scripts/settings.sh")),
        "settings.sh removed (concordd settings)",
        "still shipped",
    );
    // (was ebpf.rs, gone with b3 step 5) the kite-bypass rule set is made from RESERVED4 / RESERVED6
    let e = repo.join("native/concordd/src/gen.rs");
    let gen_src = read(&e);
    c.check(
        gen_src.contains("for l in [\"RESERVED4\", \"RESERVED6\"]")
            && gen_src.contains("crate::settings::def_list(crate::settings::DEF, l)"),
        "concordd gen (kite-bypass) reads RESERVED4/6 from the settings definition",
        "concordd gen keeps its own reserved lists",
    );
    let gen_code = gen_src.split("#[cfg(test)]").next().unwrap_or("");
    c.check(
        !gen_code.contains("\"10.0.0.0/8") && !gen_code.contains("\"192.168.0.0/16"),
        "concordd gen: no hard-coded reserved list (outside its unit tests)",
        "concordd gen hard-codes a reserved prefix",
    );
    // the other consumer, the r9 kited library's build.rs (DEFAULT_BYPASS from settings.def), was
    // retired with that library in r30 (MIGRATION.md): no second copy of the reserved lists
    c.check(
        !exists(repo.join("native/core-ebpf/build.rs")) && !exists(repo.join("native/core-ebpf/src")),
        "core-ebpf: no root package keeping its own default bypass list (kited library retired)",
        "native/core-ebpf has a root package again",
    );
    c.check(
        read(repo.join("native/concordd/src/module.rs")).contains("crate::settings::migrate_file("),
        "concordd install migrates through concordd settings",
        "concordd install: hand-written migration",
    );
    c.done();
}
