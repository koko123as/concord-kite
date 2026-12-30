//! State lock (concordd service: take / inherit / stale; concordd service rules: takes none;
//! the daemon's core watch only tries it). (Was tests/lock.sh.)
mod common;
use common::*;
use std::process::Command;
use std::time::Instant;

#[test]
fn lock() {
    let mut c = Checks::new("lock");
    let t = Tmp::new("lock");
    let repo = repo();
    let d = t.join("data");
    for s in ["run", "bin", "scripts"] {
        mkdirs(d.join(s));
    }
    copy(repo.join("files/settings.ini"), d.join("settings.ini"));
    write(d.join("token"), "tok-secret-123\n");
    let lockdir = d.join("run/api.lock");
    // `concordd service reload` takes the state lock like start / stop / apply / rollback (and is
    // done at once while the core is stopped), so it shows how a state-changing command treats it
    let svc = |args: &[&str]| -> Command {
        let mut cmd = Command::new(concordd());
        cmd.arg("service").args(args).env("CONCORD_DIR", &d).env("DIR", &d).env_remove("CONCORD_LOCKED");
        cmd
    };
    let hold = |pid: &str| {
        mkdirs(&lockdir);
        write(lockdir.join("pid"), format!("{pid}\n"));
    };
    let holder = Bg::spawn(Command::new("sleep").arg("60"));
    let h = holder.pid().to_string();
    hold(&h);
    let ld = lockdir.clone();
    let rel = std::thread::spawn(move || {
        sleep(2.0);
        rm(&ld);
    });
    let t0 = Instant::now();
    let o = run(&mut svc(&["reload"]));
    let secs = t0.elapsed().as_secs_f64();
    rel.join().unwrap();
    c.check(
        o.rc == 0,
        "lock: a waiting command gets it after the holder drops it",
        format!("reload rc={} {}", o.rc, o.out),
    );
    c.check(
        (1.0..=4.9).contains(&secs),
        "lock: waited about as long as the holder held it",
        format!("waited {secs:.1} s"),
    );
    c.check(!lockdir.is_dir(), "lock: released when the command ends", "not released");
    hold(&h);
    let t0 = Instant::now();
    let o = run(svc(&["reload"]).env("CONCORD_LOCKED", &h));
    let secs = t0.elapsed().as_secs_f64();
    c.check(
        o.rc == 0 && secs <= 1.9,
        "lock: child of the holder (CONCORD_LOCKED) does not take it again",
        format!("child rc={} after {secs:.1} s", o.rc),
    );
    c.check(
        read(lockdir.join("pid")).trim() == h,
        "lock: the child leaves the parent's lock",
        "the child released the parent's lock",
    );
    let mut w = Bg::spawn(svc(&["reload"]).env("CONCORD_LOCKED", "99999999"));
    sleep(1.0);
    c.check(
        w.alive(),
        "lock: CONCORD_LOCKED of another pid does not pass (still waiting)",
        "foreign CONCORD_LOCKED passed",
    );
    rm(&lockdir);
    w.wait();
    hold("99999999");
    let o = run(&mut svc(&["reload"]));
    c.check(
        o.rc == 0 && !lockdir.is_dir(),
        "lock: stale lock (holder gone) is recovered and released",
        format!("stale lock rc={}", o.rc),
    );
    drop(holder);
    // (`service stop` has no data plane child since b3 step 5: CONCORD_LOCKED passed on to a child
    // is checked by tests/daemon.rs, whose `concordd service` stand-in records locked=; MIGRATION.md)
    run(&mut svc(&["stop"]));
    c.check(!lockdir.is_dir(), "lock: stop released the lock", "stop left the lock");

    // the state-changing commands hold the lock; the data plane's supervisor never inherits it
    let service = repo.join("native/concordd/src/service.rs");
    c.check(
        read(&service).contains("\"start\" | \"stop\" | \"restart\" | \"apply\" | \"reload\" | \"rollback\""),
        "service: start/stop/restart/apply/reload/rollback take the lock",
        "service: lock missing",
    );
    // (Geo updates are concordd geo: tests/geo.rs checks that an automatic run only tries the
    // lock and that a run under its holder does not take it again)
    let src = read(&service);
    let action_takes = src
        .lines()
        .collect::<Vec<_>>()
        .windows(4)
        .any(|w| w[0].contains("fn action") && w[1..].iter().any(|l| l.contains("take_lock")));
    c.check(
        read(repo.join("action.sh")).contains("concordd service action") && action_takes,
        "action.sh: concordd service action takes the lock",
        "action: no lock",
    );
    // the helper rules (ebpf.rs) and the daemon's watch of the core's data plane (watch.rs) are gone
    // with b3 step 5 (the data plane is the core's kite-ebpf listener): no lock of theirs to check;
    // the eBPF preflight (ebpfdiag.rs, `concordd ebpf status|diag`) changes nothing and takes none
    let e = repo.join("native/concordd/src/ebpfdiag.rs");
    c.not(&e, "take_lock\\|STATE_LOCK", "concordd ebpf status|diag takes no lock");
    for f in ["ebpf.rs", "watch.rs", "rules.rs"] {
        c.check(!exists(repo.join("native/concordd/src").join(f)), format!("{f} removed"), format!("{f} still there"));
    }
    c.done();
}
