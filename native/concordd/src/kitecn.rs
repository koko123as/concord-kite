//! kite-cn: the CN networks the kite-ebpf listener's `bypass-rule-set` names (docs/ebpf-config.md
//! §12, EBPF_LOCAL_BYPASS_CN / EBPF_SHARED_BYPASS_CN). Same source as NetProxy's `geoip/cn`
//! (.github/resources.json: MetaCubeX/meta-rules-dat `geo/geoip/cn`, branch `sing`, a .srs rule set
//! for sing-box); concord reads text, so the `meta` branch's `geo/geoip/cn.list` (one CIDR per
//! line, IPv4 and IPv6) is downloaded with the bundled curl (fetch.rs, bin/curl) into
//! run/providers/kite-cn.txt, the file rule-provider gen.rs writes. It is refreshed once a day
//! (sing-box remote rule sets: update_interval 1d) by the updater; a download that fails or does not
//! look like a CIDR list keeps the file in place. (Was mmdb.rs: the lists cut from Country.mmdb.)
//! `concordd kitecn update` and the panel's `?a=kitecn_update` refresh it at once (they replaced
//! `concordd geo update` / `?a=geo_update`: NetProxy refreshes rule sets, not the Geo databases).
//! Test hook (env): KITE_CN_URL.
use std::fs;
use std::time::Instant;

use crate::fetch::{self, Opts};
use crate::paths::Layout;
use crate::util::{self, cat, digits, log};

pub const URL: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list";
/// largest list accepted (the list is about 100 KB)
const MAX: u64 = 4 << 20;
/// at least this many networks, else the download is not taken (an error page, a cut file)
const MIN_LINES: usize = 1000;
/// seconds between two refreshes (sing-box remote rule set default update_interval: 1d)
pub const EVERY: u64 = 86400;

fn url() -> String {
    std::env::var("KITE_CN_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| URL.to_string())
}

/// run/providers/kite-cn.txt
pub fn file(lay: &Layout) -> std::path::PathBuf {
    lay.run.join("providers").join("kite-cn.txt")
}

fn stamp(lay: &Layout) -> std::path::PathBuf {
    lay.run.join("kite-cn.stamp")
}

/// When the next refresh is due (unix seconds; 0 = now): at once while the file is missing or
/// empty (gen writes it empty until the first download), else a day after the last one.
pub fn next_due(lay: &Layout) -> u64 {
    if !crate::util::nonempty(&file(lay)) {
        return 0;
    }
    digits(&cat(&stamp(lay))).parse::<u64>().map(|l| l + EVERY).unwrap_or(0)
}

/// One CIDR (IPv4 or IPv6 address / prefix length within range).
fn cidr_ok(l: &str) -> bool {
    let Some((a, n)) = l.split_once('/') else { return false };
    let Ok(n) = n.parse::<u8>() else { return false };
    match a.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => n <= 32,
        Ok(std::net::IpAddr::V6(_)) => n <= 128,
        Err(_) => false,
    }
}

/// The list's networks (blank and `#` lines dropped, repeats once), or why it is refused.
pub fn parse(text: &str) -> Result<Vec<&str>, String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if !cidr_ok(l) {
            return Err(format!("不是网段列表（{}）", l.chars().take(40).collect::<String>()));
        }
        if seen.insert(l) {
            out.push(l);
        }
    }
    if out.len() < MIN_LINES {
        return Err(format!("只有 {} 个网段，少于 {MIN_LINES}", out.len()));
    }
    Ok(out)
}

/// Download the list and replace run/providers/kite-cn.txt when it changed. Ok(true) when the file
/// changed (the running core has to reload it).
pub fn update(lay: &Layout, deadline: Instant) -> Result<bool, String> {
    let w = lay.scratch("kitecn");
    let _ = fs::remove_dir_all(&w);
    fs::create_dir_all(&w).map_err(|e| format!("kite-cn：{e}"))?;
    let dl = w.join("cn.list");
    let mut o = Opts::download();
    o.deadline = Some(deadline);
    o.max_bytes = Some(MAX);
    let u = url();
    let got = fetch::get(lay, &u, &dl, &o).map_err(|e| e.why).and_then(|_| {
        let t = util::read_text(&dl).unwrap_or_default();
        parse(&t).map(|v| v.join("\n") + "\n")
    });
    let _ = fs::remove_dir_all(&w);
    let body = got.map_err(|e| {
        log(lay, "kite-cn", &format!("update failed: {e}"));
        format!("kite-cn 网段更新失败：{e}")
    })?;
    let f = file(lay);
    let _ = fs::create_dir_all(f.parent().unwrap_or(&lay.run));
    let changed = util::read_text(&f).as_deref() != Some(body.as_str());
    if changed {
        util::write_atomic(&f, body.as_bytes(), 0o644).map_err(|e| format!("kite-cn 网段未写出：{e}"))?;
        log(lay, "kite-cn", &format!("updated: {} networks from {}", body.lines().count(), fetch::host(&u)));
    }
    let _ = fs::write(stamp(lay), format!("{}\n", util::now_secs()));
    Ok(changed)
}

/// Refresh now and, when the list changed, reload the running profile (the core re-reads its file
/// rule-provider). The caller holds the state lock. Ok: the message for the user.
pub fn update_now(lay: &Layout, deadline: Instant) -> Result<String, String> {
    let changed = update(lay, deadline)?;
    Ok(if changed { reload(lay) } else { unchanged() })
}

/// the answer when the list did not change
pub fn unchanged() -> String {
    "kite-cn 网段已是最新".into()
}

/// After a changed list: reload the running profile (the caller holds the state lock; BUG-8: the
/// panel downloads without it and takes it only for this). The message for the user.
pub fn reload(lay: &Layout) -> String {
    let n = util::read_text(&file(lay)).unwrap_or_default().lines().count();
    let _ = util::run_service(lay, &["reload"], true, crate::util::Limit::Apply);
    format!("kite-cn 网段已更新（{n} 条）")
}

/// `concordd kitecn update`
pub fn main(lay: &Layout, args: &[String]) -> i32 {
    if args.first().map(String::as_str) != Some("update") {
        eprintln!("usage: concordd kitecn update");
        return 2;
    }
    let Ok(_g) = util::cli_lock(lay, true) else {
        println!("ERROR 正在执行其他操作，请稍后再试");
        return 1;
    };
    util::set_caller(&std::env::var("CONCORD_CALLER").unwrap_or_else(|_| "concordd kitecn".into()));
    match update_now(lay, Instant::now() + crate::util::Limit::Download.dur()) {
        Ok(m) => {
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
    fn kite_cn_list() {
        assert!(cidr_ok("1.0.1.0/24") && cidr_ok("240e::/20") && cidr_ok("0.0.0.0/0"));
        assert!(!cidr_ok("1.0.1.0/33") && !cidr_ok("240e::/129") && !cidr_ok("1.0.1.0") && !cidr_ok("<html>"));
        let mut t = String::from("# cn\n\n");
        for i in 0..1000 {
            t.push_str(&format!("10.{}.{}.0/24\n", i / 256, i % 256));
        }
        t.push_str("10.0.0.0/24\n240e::/20\n");
        let v = parse(&t).unwrap();
        assert_eq!(v.len(), 1001);
        assert_eq!(v.last(), Some(&"240e::/20"));
        assert!(parse("1.0.1.0/24\n").unwrap_err().contains("少于"));
        assert!(parse(&format!("{t}<!doctype html>\n")).is_err());
    }
}
