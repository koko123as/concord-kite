//! Exit address of the core, as the dashboard's status card shows it (FlClash's current outbound
//! card). The lookup goes through the core itself: the generator (gen.rs) gives every generated profile a
//! loopback-only HTTP listener (`listeners: concord-probe`, PROBE_PORT, 127.0.0.1, user `probe`
//! with the panel token as password), and this module sends a plain-HTTP request to an IP service
//! through it. The core routes that request like any app's (rules, mode, the selected node of the
//! group a rule picks), so the answer follows a node switch at once. A browser-side lookup (the
//! panel used to fetch https://ipinfo.io from the browser) depends on whether the browser itself is
//! proxied, and on its ad blocker, which is why it was often empty or showed the direct address.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Default, PartialEq)]
pub struct Info {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub org: String,
    pub source: &'static str,
}

/// IP services, in order: plain HTTP only (the request reaches the node as a proxy request, no TLS
/// library needed here). ip-api.com has country / city / org; Cloudflare's trace page is the
/// fallback with address and country code only.
pub const PROVIDERS: &[(&str, &str, &str)] = &[
    ("ip-api.com", "ip-api.com", "/json/?fields=status,message,country,countryCode,city,isp,org,as,query&lang=zh-CN"),
    ("cloudflare", "www.cloudflare.com", "/cdn-cgi/trace"),
];

fn b64(s: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for ch in s.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= ch.len() {
                o.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

/// value of a top-level JSON string field (flat objects such as ip-api's answer)
pub fn jfield(body: &str, k: &str) -> String {
    let pat = format!("\"{k}\"");
    let Some(i) = body.find(&pat) else { return String::new() };
    let rest = body[i + pat.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else { return String::new() };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('"') else { return String::new() };
    let mut o = String::new();
    let mut it = rest.chars();
    while let Some(c) = it.next() {
        match c {
            '"' => break,
            '\\' => match it.next() {
                Some('n') => o.push(' '),
                Some('t') => o.push(' '),
                Some('u') => {
                    let h: String = it.by_ref().take(4).collect();
                    if let Some(ch) = u32::from_str_radix(&h, 16).ok().and_then(char::from_u32) {
                        o.push(ch);
                    }
                }
                Some(x) => o.push(x),
                None => break,
            },
            c => o.push(c),
        }
    }
    o
}

pub fn dechunk(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let Some(e) = b[i..].windows(2).position(|w| w == b"\r\n") else { break };
        let line = String::from_utf8_lossy(&b[i..i + e]).to_string();
        let n = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        i += e + 2;
        if n == 0 || i + n > b.len() {
            if i + n > b.len() {
                o.extend_from_slice(&b[i.min(b.len())..]);
            }
            break;
        }
        o.extend_from_slice(&b[i..i + n]);
        i += n + 2;
    }
    o
}

/// One GET through the core's probe listener: (status, body) or why it failed, in words.
fn get(port: u16, auth: &str, host: &str, path: &str, deadline: Instant) -> Result<(u16, String), String> {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let left = || deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(50));
    let mut s = TcpStream::connect_timeout(&addr, left().min(Duration::from_secs(3))).map_err(|e| {
        if e.kind() == std::io::ErrorKind::ConnectionRefused {
            format!("核心的出口查询端口 127.0.0.1:{port} 没有打开（配置是旧版本生成的？重启核心后生效）")
        } else {
            format!("连不上核心的出口查询端口 127.0.0.1:{port}：{e}")
        }
    })?;
    let _ = s.set_write_timeout(Some(left()));
    let req = format!(
        "GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\nUser-Agent: concord-kite\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).map_err(|e| format!("发送请求失败：{e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if Instant::now() >= deadline {
            return Err(format!("{host} 在时限内没有回应（经核心，所选节点可能不通）"));
        }
        let _ = s.set_read_timeout(Some(left()));
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 65536 {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err(format!("{host} 在时限内没有回应（经核心，所选节点可能不通）"));
            }
            Err(e) => {
                if buf.is_empty() {
                    return Err(format!("核心关闭了连接：{e}"));
                }
                break;
            }
        }
    }
    let Some(he) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(if buf.is_empty() {
            "核心没有返回任何数据就关闭了连接".into()
        } else {
            "核心返回的不是 HTTP 应答".into()
        });
    };
    let head = String::from_utf8_lossy(&buf[..he]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let mut body = buf[he + 4..].to_vec();
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        body = dechunk(&body);
    }
    Ok((code, String::from_utf8_lossy(&body).into_owned()))
}

fn parse(src: &'static str, body: &str) -> Result<Info, String> {
    if src == "cloudflare" {
        let mut i = Info { source: src, ..Default::default() };
        for l in body.lines() {
            if let Some(v) = l.strip_prefix("ip=") {
                i.ip = v.trim().into();
            } else if let Some(v) = l.strip_prefix("loc=") {
                i.country_code = v.trim().into();
            }
        }
        return if i.ip.is_empty() { Err("应答里没有 ip=".into()) } else { Ok(i) };
    }
    if jfield(body, "status") != "success" {
        let m = jfield(body, "message");
        return Err(if m.is_empty() { "应答不是预期的 JSON".into() } else { m });
    }
    let org = jfield(body, "org");
    let org = if org.is_empty() { jfield(body, "isp") } else { org };
    let org = if org.is_empty() { jfield(body, "as") } else { org };
    Ok(Info {
        ip: jfield(body, "query"),
        country: jfield(body, "country"),
        country_code: jfield(body, "countryCode"),
        city: jfield(body, "city"),
        org,
        source: src,
    })
}

/// Ask the providers in turn through the core (each gets what is left of `total`, at least the
/// first gets most of it). Err holds every provider's reason, joined.
pub fn lookup(
    port: u16,
    token: &str,
    total: Duration,
    providers: &[(&'static str, &str, &str)],
) -> Result<Info, String> {
    let auth = b64(format!("probe:{token}").as_bytes());
    let end = Instant::now() + total;
    let mut why = Vec::new();
    for (i, (src, host, path)) in providers.iter().enumerate() {
        let now = Instant::now();
        if now >= end {
            break;
        }
        // the first provider may use 70 % of the time, the rest share what is left
        let share = if i + 1 < providers.len() { (end - now).mul_f32(0.7) } else { end - now };
        let r = get(port, &auth, host, path, now + share);
        match r {
            Ok((200, body)) => match parse(src, &body) {
                Ok(info) => return Ok(info),
                Err(e) => why.push(format!("{host}：{e}")),
            },
            Ok((407, _)) | Ok((403, _)) => {
                why.push(format!("核心拒绝了出口查询（HTTP 407/403，探测端口的密码与面板密码不一致？重启核心后生效）"));
                break;
            }
            Ok((code, body)) => {
                let b: String = body.chars().filter(|c| !c.is_control()).take(120).collect();
                why.push(format!(
                    "{host}：HTTP {code}{}",
                    if b.trim().is_empty() { String::new() } else { format!("（{}）", b.trim()) }
                ));
            }
            Err(e) => {
                let refused = e.contains("没有打开") || e.contains("连不上");
                why.push(if refused { e } else { format!("{host}：{e}") });
                if refused {
                    break;
                }
            }
        }
    }
    Err(why.join("；"))
}

/// Answer of a=exitip: {"ok":true,ip,country,countryCode,city,org,source,via} or Err(reason)
pub fn to_json(i: &Info, port: u16) -> String {
    use crate::util::json_str;
    format!(
        "{{\"ok\":true,\"ip\":{},\"country\":{},\"countryCode\":{},\"city\":{},\"org\":{},\"source\":{},\"via\":{}}}",
        json_str(&i.ip),
        json_str(&i.country),
        json_str(&i.country_code),
        json_str(&i.city),
        json_str(&i.org),
        json_str(i.source),
        json_str(&format!("core 127.0.0.1:{port}"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn base64() {
        assert_eq!(b64(b"probe:abc"), "cHJvYmU6YWJj");
        assert_eq!(b64(b"ab"), "YWI=");
        assert_eq!(b64(b"a"), "YQ==");
    }

    #[test]
    fn fields() {
        let b = r#"{"status":"success","country":"新加坡","countryCode":"SG","city":"Singapore","isp":"X","org":"Akamai \"Linode\"","as":"AS63949","query":"1.2.3.4"}"#;
        let i = parse("ip-api.com", b).unwrap();
        assert_eq!(i.ip, "1.2.3.4");
        assert_eq!(i.country_code, "SG");
        assert_eq!(i.country, "新加坡");
        assert_eq!(i.org, "Akamai \"Linode\"");
        let e = parse("ip-api.com", r#"{"status":"fail","message":"reserved range"}"#).unwrap_err();
        assert_eq!(e, "reserved range");
        let c = parse("cloudflare", "fl=1\nip=5.6.7.8\nloc=JP\n").unwrap();
        assert_eq!((c.ip.as_str(), c.country_code.as_str()), ("5.6.7.8", "JP"));
        assert_eq!(dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), b"abcde");
    }

    // a fake core listener: checks the proxy request and its credentials, answers like ip-api
    fn fake(reply: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 2048];
            let n = s.read(&mut b).unwrap();
            let req = String::from_utf8_lossy(&b[..n]).to_string();
            let _ = s.write_all(reply.as_bytes());
            req
        });
        (port, h)
    }

    #[test]
    fn through_the_core() {
        let (port, h) = fake("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"success\",\"countryCode\":\"SG\",\"query\":\"9.9.9.9\",\"org\":\"N\"}");
        let i = lookup(port, "abc", Duration::from_secs(5), &PROVIDERS[..1]).unwrap();
        assert_eq!(i.ip, "9.9.9.9");
        let req = h.join().unwrap();
        assert!(req.starts_with("GET http://ip-api.com/json/"), "{req}");
        assert!(req.contains("Proxy-Authorization: Basic cHJvYmU6YWJj"), "{req}");
    }

    #[test]
    fn reasons() {
        // nobody listening: says which port and what to do
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let e = lookup(port, "t", Duration::from_secs(2), PROVIDERS).unwrap_err();
        assert!(e.contains("没有打开"), "{e}");
        // the core answers 502 (node down): HTTP code and body in the reason
        let (port, _h) = fake("HTTP/1.1 502 Bad Gateway\r\n\r\ndial failed");
        let e = lookup(port, "t", Duration::from_secs(3), &PROVIDERS[..1]).unwrap_err();
        assert!(e.contains("HTTP 502") && e.contains("dial failed"), "{e}");
        // accepts and never answers: bounded by the time limit
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = Instant::now();
        let e = lookup(port, "t", Duration::from_secs(2), PROVIDERS).unwrap_err();
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
        assert!(e.contains("没有回应"), "{e}");
        drop(l);
    }
}
