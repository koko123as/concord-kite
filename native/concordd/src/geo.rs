//! geo: GeoIP / GeoSite database updates with sha256 checks (was scripts/geo.sh; fix17, idea from
//! honk's geodata). Only databases the module already has in run/ are refreshed, each from the
//! MetaCubeX meta-rules-dat release (GEO_BASE_URL overrides it) together with its .sha256sum; a
//! database is replaced only when the download matches its checksum and differs from the one in
//! place. After a change the running core reloads its profile (`concordd service reload`).
//!
//! `concordd geo update [force]` prints one line "OK message" / "ERROR message" (exit 0 / 1);
//! without force it does nothing until GEO_UPDATE_HOURS have passed (and only with
//! GEO_AUTO_UPDATE=1). The terminal command takes the state lock itself (force waits for it, an
//! automatic run gives up with "ERROR busy", exit 75); the panel API and the updater call
//! `update` in-process while they hold it.
use std::fs;
use std::time::Instant;

use crate::fetch::{self, Opts};
use crate::mmdb;
use crate::paths::Layout;
use crate::settings::Ini;
use crate::sha256;
use crate::util::{self, cat, digits, log, run_service, Limit, STATE_LOCK};

const BASE: &str = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest";
/// largest database accepted (the release's biggest, geoip.dat, is a few tens of MB at most)
const MAX_DB: u64 = 64 << 20;
/// local file in run/ : asset of the release
const FILES: [(&str, &str); 4] = [
    ("Country.mmdb", "country-lite.mmdb"),
    ("GeoSite.dat", "geosite.dat"),
    ("GeoIP.dat", "geoip.dat"),
    ("geoip.metadb", "geoip.metadb"),
];

/// GEO_UPDATE_HOURS within 6..=168 (24 when it is not a number)
fn hours(ini: &Ini) -> u64 {
    let h = ini.get("GEO_UPDATE_HOURS");
    let h: u64 = if !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit()) { h.parse().unwrap_or(24) } else { 24 };
    h.clamp(6, 168)
}

/// Whether an automatic update is due (GEO_AUTO_UPDATE=1 and GEO_UPDATE_HOURS since run/geo.stamp).
pub fn due(lay: &Layout) -> bool {
    let ini = Ini::load(&lay.settings_ini());
    if ini.get("GEO_AUTO_UPDATE") != "1" {
        return false;
    }
    let last = digits(&cat(&lay.run.join("geo.stamp")));
    match last.parse::<u64>() {
        Ok(l) if !last.is_empty() => util::now_secs().saturating_sub(l) >= hours(&ini) * 3600,
        _ => true,
    }
}

/// One update run (the caller holds the state lock). Ok / Err carry the message after OK / ERROR;
/// Ok(None) when an automatic run was not due. `deadline` bounds all downloads together.
pub fn update(lay: &Layout, force: bool, deadline: Instant) -> Result<Option<String>, String> {
    if !force && !due(lay) {
        return Ok(None);
    }
    let ini = Ini::load(&lay.settings_ini());
    let base = {
        let b = ini.raw("GEO_BASE_URL").unwrap_or("").to_string();
        if b.is_empty() {
            BASE.to_string()
        } else {
            b
        }
    };
    let w = lay.scratch("geo");
    let _ = fs::remove_dir_all(&w);
    {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(&w).map_err(|e| format!("更新失败：{e}"))?;
        let _ = fs::set_permissions(&w, fs::Permissions::from_mode(0o700));
    }
    let mut o = Opts::download();
    o.deadline = Some(deadline);
    o.max_bytes = Some(MAX_DB);
    // the checksum file is one line
    let mut os = o.clone();
    os.max_bytes = Some(4096);
    let (mut changed, mut failed, mut why) = (String::new(), String::new(), String::new());
    for (l, r) in FILES {
        let local = lay.run.join(l);
        if !local.is_file() {
            continue;
        }
        let dl = w.join(r);
        let sf = w.join(format!("{r}.sha"));
        let got = fetch::get(lay, &format!("{base}/{r}"), &dl, &o)
            .and_then(|_| fetch::get(lay, &format!("{base}/{r}.sha256sum"), &sf, &os));
        if let Err(e) = got {
            failed.push_str(&format!(" {l}"));
            why = e.why;
            continue;
        }
        let want: String =
            cat(&sf).split(' ').next().unwrap_or("").chars().filter(|c| matches!(c, '0'..='9' | 'a'..='f')).collect();
        let have = sha256::file_hex(&dl).unwrap_or_default();
        if want.len() != 64 || want != have {
            failed.push_str(&format!(" {l}(sha256)"));
            continue;
        }
        if sha256::file_hex(&local).ok().as_deref() == Some(have.as_str()) {
            continue;
        }
        let tmp = lay.run.join(format!("{l}.new"));
        let ok = (|| -> std::io::Result<()> {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dl, fs::Permissions::from_mode(0o644))?;
            // the work dir is in run/ too: rename, never a half-written database
            fs::rename(&dl, &tmp)?;
            fs::rename(&tmp, &local)
        })();
        if ok.is_ok() {
            changed.push_str(&format!(" {l}"));
        } else {
            let _ = fs::remove_file(&tmp);
            failed.push_str(&format!(" {l}"));
            why = "无法替换文件".into();
        }
    }
    let _ = fs::remove_dir_all(&w);
    if failed.is_empty() {
        let _ = fs::write(lay.run.join("geo.stamp"), format!("{}\n", util::now_secs()));
    }
    let lists = cn_lists(lay, &ini, changed.contains(" Country.mmdb"));
    if !changed.is_empty() || lists {
        if !changed.is_empty() {
            log(lay, "geo", &format!("updated{changed}"));
        }
        // the core reads the databases (and the direct-cn lists) when it loads a profile: reload
        // the running one
        let _ = run_service(lay, &["reload"], true, Limit::Apply);
    }
    if !failed.is_empty() {
        let w = if why.is_empty() { "sha256 不匹配".to_string() } else { why };
        log(lay, "geo", &format!("failed{failed}: {w}"));
        let ch = if changed.is_empty() { String::new() } else { format!("（已更新:{changed}）") };
        return Err(format!("更新失败:{failed}{ch}；{w}"));
    }
    if !changed.is_empty() {
        return Ok(Some(format!("已更新:{changed}，核心已重载")));
    }
    Ok(Some("已是最新".into()))
}

/// With the core's eBPF direct-cn on, rewrite run/kited/cn4.txt and cn6.txt from Country.mmdb
/// when the database changed or a list is missing. True when the lists were written (the core
/// then has to reload); a database that cannot be read keeps the old lists and is only logged.
fn cn_lists(lay: &Layout, ini: &Ini, mmdb_changed: bool) -> bool {
    let db = lay.run.join("Country.mmdb");
    let out = lay.run.join("kited");
    let missing = !out.join("cn4.txt").is_file() || !out.join("cn6.txt").is_file();
    if !mmdb::direct_cn_active(ini) || !db.is_file() || !(mmdb_changed || missing) {
        return false;
    }
    match mmdb::write_cn_lists(&db, &out) {
        Ok(n) => {
            log(lay, "geo", &format!("cn lists: {} IPv4, {} IPv6", n.v4, n.v6));
            true
        }
        Err(e) => {
            log(lay, "geo", &format!("cn lists not rewritten: {e}"));
            false
        }
    }
}

/// The state lock a terminal command needs: none when CONCORD_LOCKED names the live holder of
/// run/api.lock (its parent holds it), else taken here (wait: up to 120 s; try: once).
fn cli_lock(lay: &Layout, wait: bool) -> Result<Option<util::LockGuard<'static>>, ()> {
    if let Ok(h) = std::env::var("CONCORD_LOCKED") {
        let holder = cat(&lay.run.join("api.lock").join("pid"));
        if !h.is_empty() && holder.trim() == h.trim() && util::pid_alive(h.trim().parse().unwrap_or(0)) {
            return Ok(None);
        }
    }
    let d = if wait { std::time::Duration::from_secs(120) } else { std::time::Duration::ZERO };
    STATE_LOCK.take(lay, d).map(Some).ok_or(())
}

/// `concordd geo update [force]`
pub fn main(lay: &Layout, args: &[String]) -> i32 {
    let force = args.get(1).map(String::as_str) == Some("force");
    if args.first().map(String::as_str) != Some("update") {
        eprintln!("usage: concordd geo update [force]");
        return 2;
    }
    if !force && !due(lay) {
        return 0;
    }
    let Ok(_g) = cli_lock(lay, force) else {
        if force {
            println!("ERROR 正在执行其他操作，请稍后再试");
            return 1;
        }
        println!("ERROR busy");
        return 75;
    };
    util::set_caller(&std::env::var("CONCORD_CALLER").unwrap_or_else(|_| "concordd geo".into()));
    match update(lay, force, Instant::now() + Limit::Download.dur()) {
        Ok(None) => 0,
        Ok(Some(m)) => {
            println!("OK {m}");
            0
        }
        Err(e) => {
            println!("ERROR {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_hours_like_geo_sh() {
        let h = |v: &str| hours(&Ini::parse(&format!("GEO_UPDATE_HOURS={v}\n")));
        assert_eq!(h("24"), 24);
        assert_eq!(h("1"), 6);
        assert_eq!(h("1000"), 168);
        assert_eq!(h("12h"), 24);
        assert_eq!(h(""), 24);
        assert_eq!(hours(&Ini::parse("")), 24);
    }
}
