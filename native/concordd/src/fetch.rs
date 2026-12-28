//! fetch: downloads with the bundled curl (TLS stays in curl, never in concordd). The same rules as
//! lib.sh vcurl: TLS verified against Android's CA store (joined into run/cacerts.pem), names
//! resolved over DoH to fixed IPs (Android has no /etc/resolv.conf for the static curl), run as the
//! core's gid through bin/gidrun so the TProxy rules leave it alone; or, when asked, through the
//! core's loopback HTTP listener (PROBE_PORT) with the panel token as its password, given to curl
//! in a 0600 config file (-K), never on the command line.
//! Proxy-group icons for the panel come through `icon` (scripts/fetchicon.sh before).
//! Test hooks (env): CURL_NO_DOH=1, CURL_CA_FILE=PATH, VCURL_NO_GID=1, DOH_SERVERS="URL ...".
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::paths::Layout;
use crate::settings::Ini;
use crate::util::{self, redact};

/// Limits of one download.
#[derive(Clone, Debug)]
pub struct Opts {
    /// seconds to connect
    pub ct: u64,
    /// seconds per attempt
    pub mt: u64,
    pub retry: u32,
    /// extra request headers
    pub headers: Vec<String>,
    /// through the core's probe listener (the caller checked that the core runs)
    pub via_core: bool,
    /// the whole job ends here (several downloads share it); past it a download fails at once
    pub deadline: Option<std::time::Instant>,
    /// largest body accepted (curl --max-filesize; a bigger one fails with curl 63)
    pub max_bytes: Option<u64>,
    /// direct, but as root instead of the core's gid: the TProxy rules then send it through the
    /// core (used while the core runs, before the plain direct try)
    pub as_root: bool,
}

impl Opts {
    /// subscription / module / core downloads (vcurl defaults)
    pub fn download() -> Opts {
        Opts {
            ct: 15,
            mt: 120,
            retry: 1,
            headers: Vec::new(),
            via_core: false,
            deadline: None,
            max_bytes: None,
            as_root: false,
        }
    }
}

/// Why a download failed: curl's exit code and one line in words (lib.sh curl_why).
#[derive(Clone, Debug)]
pub struct Fail {
    pub why: String,
}

/// The host of an address (for messages).
pub fn host(url: &str) -> String {
    let r = url.split_once("://").map(|x| x.1).unwrap_or(url);
    r.split(['/', ':', '?']).next().unwrap_or("").to_string()
}

/// DoH servers (DOH_SERVERS env for tests, else settings, else the two fixed ones)
pub fn doh_servers(ini: &Ini) -> Vec<String> {
    let v = std::env::var("DOH_SERVERS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ini.raw("DOH_SERVERS").map(str::to_string))
        .unwrap_or_default();
    let v: Vec<String> = v.split_whitespace().map(str::to_string).collect();
    if v.is_empty() {
        vec!["https://223.5.5.5/dns-query".into(), "https://1.1.1.1/dns-query".into()]
    } else {
        v
    }
}

/// curl_why: the reason in words, with curl's own message (redacted) and the host
pub fn why(rc: i32, stderr: &str, host: &str, o: &Opts, doh: &[String], tok: &str) -> String {
    let doh_names = if std::env::var("DOH_SERVERS").map(|s| !s.trim().is_empty()).unwrap_or(false) {
        doh.join(" ")
    } else {
        "223.5.5.5 / 1.1.1.1".to_string()
    };
    let w = match rc {
        6 => format!("域名解析失败（DoH {doh_names} 都不可用）"),
        7 => "无法连接服务器（被拒绝或网络不通）".into(),
        28 => format!("超时（连接 {} 秒 / 总共 {} 秒）", o.ct, o.mt),
        35 => "TLS 握手失败（连接被干扰或重置）".into(),
        52 | 56 => "连接被重置或没有回应".into(),
        63 => "文件超过大小上限".into(),
        60 | 77 => "证书校验失败（系统时间不对或连接被劫持）".into(),
        22 => "服务器返回错误".into(),
        127 => "找不到 bin/curl".into(),
        124 => "超时，已终止".into(),
        _ => "下载失败".into(),
    };
    let red = redact(stderr, tok);
    let cl = red
        .lines()
        .filter(|l| {
            l.starts_with("curl: (") && l[7..].split(')').next().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .last()
        .map(|l| l.split_once(") ").map(|x| x.1).unwrap_or("").to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| red.lines().filter(|l| !l.trim().is_empty()).last().map(str::to_string))
        .unwrap_or_default();
    format!("{host}：{w}（curl {rc}{}）", if cl.is_empty() { String::new() } else { format!("：{cl}") })
}

/// SUB_UA, else clash.meta (newlines dropped: it goes on curl's command line)
pub fn user_agent(ini: &Ini) -> String {
    let u: String = ini.raw("SUB_UA").unwrap_or("").chars().filter(|c| *c != '\n' && *c != '\r').collect();
    if u.is_empty() {
        "clash.meta".to_string()
    } else {
        u
    }
}

/// The CA file curl verifies against: CURL_CA_FILE (tests), else Android's store as one PEM.
pub fn ca_file(lay: &Layout) -> Option<PathBuf> {
    match std::env::var_os("CURL_CA_FILE") {
        Some(f) => Some(PathBuf::from(f)),
        None => ca_bundle(lay),
    }
}

/// Android's CA store as one PEM file (OpenSSL 3 cannot look up Android's old-hash file names),
/// rebuilt when the system store is newer.
fn ca_bundle(lay: &Layout) -> Option<PathBuf> {
    let src = ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_dir())?;
    let cb = lay.run.join("cacerts.pem");
    let newest = fs::read_dir(src).ok()?.filter_map(|e| e.ok()?.metadata().ok()?.modified().ok()).max();
    let have = fs::metadata(&cb).ok().filter(|m| m.len() > 0).and_then(|m| m.modified().ok());
    if have.is_none() || newest > have {
        let mut all = Vec::new();
        for e in fs::read_dir(src).ok()?.flatten() {
            if let Ok(b) = fs::read(e.path()) {
                all.extend_from_slice(&b);
            }
        }
        if !all.windows(17).any(|w| w == b"BEGIN CERTIFICATE") {
            return None;
        }
        util::write_atomic(&cb, &all, 0o644).ok()?;
    }
    Some(cb)
}

fn gidrun(lay: &Layout) -> Option<PathBuf> {
    if std::env::var("VCURL_NO_GID").as_deref() == Ok("1") {
        return None;
    }
    let g = lay.bin("gidrun");
    let ok = Command::new(&g)
        .arg("/system/bin/true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        Some(g)
    } else {
        None
    }
}

/// Download `url` to `out` (curl -fsSL; the file is curl's to write). Bounded: every attempt by
/// curl's own limits, the whole call by a kill -9 of its process group.
pub fn get(lay: &Layout, url: &str, out: &Path, o: &Opts) -> Result<(), Fail> {
    let ini = Ini::load(&lay.settings_ini());
    let tok = util::token(lay);
    let curl = lay.bin("curl");
    let doh = doh_servers(&ini);
    let fail = |rc: i32, err: &str| Fail { why: why(rc, err, &host(url), o, &doh, &tok) };
    if !curl.is_file() {
        return Err(fail(127, ""));
    }
    let ua = user_agent(&ini);
    // private scratch for the proxy config (-K)
    let sd = lay.scratch(&format!("fetch{}", seq()));
    let _ = fs::remove_dir_all(&sd);
    let mut base: Vec<String> = vec!["-q".into(), "-fsSL".into(), "--proto".into(), "=https,http".into()];
    base.extend([
        "--connect-timeout".into(),
        o.ct.to_string(),
        "--max-time".into(),
        o.mt.to_string(),
        "--retry".into(),
        o.retry.to_string(),
    ]);
    base.extend(["-A".into(), ua]);
    if let Some(f) = ca_file(lay) {
        base.extend(["--cacert".into(), f.display().to_string()]);
    }
    if let Some(m) = o.max_bytes {
        base.extend(["--max-filesize".into(), m.to_string()]);
    }
    for h in &o.headers {
        base.extend(["-H".into(), h.clone()]);
    }
    let mut runner: Option<PathBuf> = None;
    let mut dohs: Vec<Option<String>> = vec![None];
    if o.via_core {
        let port = ini.num("PROBE_PORT", 7894);
        if fs::create_dir_all(&sd).is_err() {
            return Err(fail(1, "cannot create a work directory"));
        }
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&sd, fs::Permissions::from_mode(0o700));
        }
        let cfg = sd.join("proxy.conf");
        let line = format!("proxy-user = \"probe:{}\"\n", tok.replace('\\', "\\\\").replace('"', "\\\""));
        if util::write_atomic(&cfg, line.as_bytes(), 0o600).is_err() {
            let _ = fs::remove_dir_all(&sd);
            return Err(fail(1, "cannot write the proxy config"));
        }
        base.extend(["-x".into(), format!("http://127.0.0.1:{port}"), "-K".into(), cfg.display().to_string()]);
    } else {
        runner = if o.as_root { None } else { gidrun(lay) };
        if std::env::var_os("CURL_NO_DOH").is_none() {
            dohs = doh.iter().cloned().map(Some).collect();
        }
    }
    let per = Duration::from_secs((o.mt + 5) * (o.retry as u64 + 1) + o.ct);
    let mut res = Err(fail(6, ""));
    for d in &dohs {
        let per = match o.deadline {
            Some(t) => {
                let left = t.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    res = Err(fail(124, ""));
                    break;
                }
                per.min(left)
            }
            None => per,
        };
        let mut c = match &runner {
            Some(g) => {
                let mut c = Command::new(g);
                c.arg(&curl);
                c
            }
            None => Command::new(&curl),
        };
        c.args(&base);
        if let Some(d) = d {
            c.args(["--doh-url", d]);
        }
        c.arg("-o")
            .arg(out)
            .arg("--")
            .arg(url)
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY");
        let r = util::run_limited(c, None, per);
        if r.code == 0 {
            res = Ok(());
            break;
        }
        res = Err(fail(r.code, &r.stderr));
        if r.code != 6 {
            break;
        }
    }
    let _ = fs::remove_dir_all(&sd);
    res
}

fn seq() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::SeqCst)
}

/// One proxy-group icon for the panel (was scripts/fetchicon.sh): short limits (5 s to connect,
/// 10 s per try, no retry, at most 1 MB; ICON_CT / ICON_MT override), the whole call ends by
/// `deadline`. The icons usually sit on GitHub raw / jsDelivr: while the core runs first as root
/// (the TProxy rules send it through the core), then direct as the core's gid like every other
/// download. `out` holds a non-empty body on success and is removed on failure.
pub fn icon(lay: &Layout, url: &str, out: &Path, deadline: std::time::Instant) -> Result<(), Fail> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(Fail { why: "bad url".into() });
    }
    let n = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(d);
    let mut o = Opts {
        ct: n("ICON_CT", 5),
        mt: n("ICON_MT", 10),
        retry: 0,
        headers: Vec::new(),
        via_core: false,
        deadline: Some(deadline),
        max_bytes: Some(1 << 20),
        as_root: false,
    };
    let try_get = |o: &Opts| {
        let r = get(lay, url, out, o);
        match r {
            Ok(()) if fs::metadata(out).map(|m| m.len() > 0).unwrap_or(false) => Ok(()),
            Ok(()) => Err(Fail { why: format!("{}：返回空文件", host(url)) }),
            Err(e) => Err(e),
        }
    };
    if core_running(lay) {
        o.as_root = true;
        if try_get(&o).is_ok() {
            return Ok(());
        }
        o.as_root = false;
    }
    let r = try_get(&o);
    if r.is_err() {
        let _ = fs::remove_file(out);
    }
    r
}

/// Whether the core runs (its pid file names a live concord process).
pub fn core_running(lay: &Layout) -> bool {
    util::alive(&lay.run.join("concord.pid"), "concord").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn why_like_curl_why() {
        let o = Opts {
            ct: 8,
            mt: 20,
            retry: 0,
            headers: vec![],
            via_core: false,
            deadline: None,
            max_bytes: None,
            as_root: false,
        };
        let w = why(28, "curl: (28) Connection timed out after 8001 milliseconds\n", "api.github.com", &o, &[], "");
        assert_eq!(
            w,
            "api.github.com：超时（连接 8 秒 / 总共 20 秒）（curl 28：Connection timed out after 8001 milliseconds）"
        );
        let w = why(
            22,
            "curl: (22) The requested URL returned error: 404 https://x.example/a?t=1\n",
            "x.example",
            &o,
            &[],
            "",
        );
        assert_eq!(w, "x.example：服务器返回错误（curl 22：The requested URL returned error: 404 <url>）");
        assert_eq!(host("https://raw.githubusercontent.com:443/a/b"), "raw.githubusercontent.com");
    }
}
