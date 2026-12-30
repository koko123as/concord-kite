//! In-process stand-ins for the network peers concordd talks to (they replaced
//! tests/profile/server.py, tests/panel/mock-controller.mjs and tests/panel/mock-probe.py): each
//! runs on threads of the test process until it ends.
use super::http::{iso_time, js, now_ms, pct_decode, read_request, respond, serve};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One write(2) per line: `writeln!` on a File writes the text and the newline separately, and
/// two handler threads appending at once then interleave ("{a}{b}\n\n"), losing both lines.
fn append_line(f: &Path, line: &str) {
    if let Ok(mut h) = OpenOptions::new().create(true).append(true).open(f) {
        let _ = h.write_all(format!("{line}\n").as_bytes());
    }
}

// ------------------------------------------------------------------ subscription server

/// The subscription server of the profile tests (was tests/profile/server.py, Python's
/// http.server: HTTP/1.0 responses, 404 for unknown paths): fixtures from `dir`, with the
/// subscription headers each route sends.
pub fn subscription_server(port: u16, dir: &Path) {
    let dir = dir.to_path_buf();
    serve(port, move |mut s| {
        let Some(r) = read_request(&mut s) else { return };
        if r.method != "GET" {
            return respond(&mut s, "HTTP/1.0", 501, &[("Content-Type", "text/html;charset=utf-8")], b"");
        }
        let p = r.path();
        if p == "/big" {
            // 21 MiB that starts like a profile: more than the 20 MB the worker accepts
            let n = 21 * 1024 * 1024;
            let _ = s.write_all(format!("HTTP/1.0 200 OK\r\nContent-Length: {n}\r\n\r\n").as_bytes());
            let mut chunk = b"proxies:\n".to_vec();
            chunk.resize(1024 * 1024, b'#');
            for _ in 0..21 {
                if s.write_all(&chunk).is_err() {
                    return;
                }
                chunk = vec![b'#'; 1024 * 1024];
            }
            return;
        }
        if p == "/ua" {
            let body = format!("proxies: []\n# ua={}\n", r.header("User-Agent").unwrap_or(""));
            return respond(&mut s, "HTTP/1.0", 200, &[], body.as_bytes());
        }
        let route: Option<(Option<&str>, Vec<(&str, &str)>)> = match p {
            "/sub.yaml" => Some((
                Some("sub.yaml"),
                vec![
                    ("subscription-userinfo", "upload=10; download=20; total=1000; expire=1900000000"),
                    ("profile-update-interval", "6"),
                    ("content-disposition", "attachment; filename*=UTF-8''%E6%9C%BA%E5%9C%BA%20Z.yaml"),
                ],
            )),
            "/sub2.yaml" => Some((
                Some("sub.yaml"),
                vec![
                    ("Subscription-Userinfo", "upload=1; download=2; total=3; expire=4"),
                    ("profile-update-interval", "48"),
                ],
            )),
            "/plain.yaml" => {
                Some((Some("sub.yaml"), vec![("content-disposition", "attachment; filename=\"plain name.yaml\"")]))
            }
            "/bom.yaml" => Some((Some("bom-crlf.yaml"), vec![])),
            "/b64" => Some((Some("b64.txt"), vec![])),
            "/script.js" => Some((Some("script.js"), vec![])),
            "/empty" => Some((None, vec![])),
            _ => None,
        };
        match route {
            None => {
                let body = b"<!DOCTYPE HTML>\n<html><body><h1>Error response</h1><p>Error code: 404</p><p>Message: File not found.</p></body></html>\n";
                respond(&mut s, "HTTP/1.0", 404, &[("Content-Type", "text/html;charset=utf-8")], body)
            }
            Some((file, headers)) => {
                let body = file.map(|f| std::fs::read(dir.join(f)).unwrap_or_default()).unwrap_or_default();
                respond(&mut s, "HTTP/1.0", 200, &headers, &body)
            }
        }
    });
}

// ------------------------------------------------------------------ mock core controller

/// A 4x4 PNG (zlib-compressed RGB), the icon of the PROXY group.
const ICON_PNG: [u8; 73] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x04, 0x08, 0x02, 0x00, 0x00, 0x00, 0x26, 0x93, 0x09, 0x29, 0x00, 0x00, 0x00, 0x10, 0x49,
    0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xd0, 0xa8, 0xb8, 0x03, 0x47, 0x0c, 0xc4, 0x71, 0x00, 0x5e, 0x92, 0x17, 0xc1,
    0xe9, 0x58, 0xe2, 0x51, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

struct Group {
    kind: &'static str,
    now: String,
    all: Vec<&'static str>,
    icon: Option<String>,
}

struct Ctl {
    mode: String,
    groups: BTreeMap<&'static str, Group>,
    /// connection ids still open
    conns: Vec<u32>,
    started: i64,
}

/// The core's Clash-compatible external controller for the panel end-to-end test (was
/// tests/panel/mock-controller.mjs): the routes the panel uses, the websocket streams (traffic /
/// memory / logs / connections) and a subscription file, with mihomo-style CORS and secret
/// checks. Every request is appended to `calls` as one JSON line ({m, p, q, b} / {m, p, ua}).
#[derive(Clone)]
pub struct MockController(Arc<Mutex<Ctl>>);

const NODES: [(&str, &str, u32); 5] = [
    ("HK 01", "Shadowsocks", 120),
    ("JP-02", "Trojan", 0),
    ("US 03", "Vmess", 780),
    ("DIRECT", "Direct", 0),
    ("REJECT", "Reject", 0),
];

impl MockController {
    pub fn start(port: u16, secret: &str, calls: &Path, sub_file: &Path) -> MockController {
        let mut groups = BTreeMap::new();
        // the core returns each group's `icon:` (concord crates/controller shapes.rs group()); one
        // that loads, one whose address answers 404 (the panel falls back to the first letter)
        groups.insert(
            "PROXY",
            Group {
                kind: "Selector",
                now: "HK 01".into(),
                all: vec!["AUTO", "HK 01", "JP-02", "US 03", "DIRECT"],
                icon: Some(format!("http://127.0.0.1:{port}/icons/proxy.png")),
            },
        );
        groups.insert(
            "AUTO",
            Group {
                kind: "URLTest",
                now: "HK 01".into(),
                all: vec!["HK 01", "JP-02", "US 03"],
                icon: Some(format!("http://127.0.0.1:{port}/icons/missing.png")),
            },
        );
        groups.insert(
            "GLOBAL",
            Group { kind: "Selector", now: "PROXY".into(), all: vec!["PROXY", "AUTO", "DIRECT", "REJECT"], icon: None },
        );
        let m = MockController(Arc::new(Mutex::new(Ctl {
            mode: "rule".into(),
            groups,
            conns: vec![1, 2, 3],
            started: now_ms(),
        })));
        let (me, secret, calls, sub) = (m.clone(), secret.to_string(), calls.to_path_buf(), sub_file.to_path_buf());
        serve(port, move |s| me.handle(s, &secret, &calls, &sub));
        m
    }

    /// The node selected in a group (the probe listener routes by it).
    pub fn selected(&self, group: &str) -> String {
        self.0.lock().unwrap().groups.get(group).map(|g| g.now.clone()).unwrap_or_default()
    }

    fn node_json(name: &str, kind: &str, delay: u32) -> String {
        let history = if delay > 0 {
            format!("[{{\"time\":{},\"delay\":{delay}}}]", js(&iso_time(now_ms()), false))
        } else {
            "[]".into()
        };
        format!("{{\"name\":{},\"type\":{},\"udp\":true,\"history\":{history}}}", js(name, false), js(kind, false))
    }

    fn proxies_json(c: &Ctl) -> String {
        let mut parts: Vec<String> =
            NODES.iter().map(|(n, k, d)| format!("{}:{}", js(n, false), Self::node_json(n, k, *d))).collect();
        for name in ["PROXY", "AUTO", "GLOBAL"] {
            let g = &c.groups[name];
            let all: Vec<String> = g.all.iter().map(|a| js(a, false)).collect();
            let icon = g.icon.as_ref().map(|i| format!(",\"icon\":{}", js(i, false))).unwrap_or_default();
            parts.push(format!(
                "{}:{{\"name\":{},\"type\":{},\"now\":{},\"all\":[{}],\"history\":[],\"udp\":true{icon}}}",
                js(name, false),
                js(name, false),
                js(g.kind, false),
                js(&g.now, false),
                all.join(",")
            ));
        }
        format!("{{{}}}", parts.join(","))
    }

    fn conns_json(c: &Ctl) -> String {
        let items: Vec<String> = c
            .conns
            .iter()
            .map(|&i| {
                format!(
                    "{{\"id\":\"c{i}\",\"upload\":{},\"download\":{},\"start\":{},\"chains\":[\"HK 01\",\"PROXY\"],\"rule\":\"DOMAIN-SUFFIX\",\"rulePayload\":\"example.com\",\"metadata\":{{\"network\":\"tcp\",\"type\":\"TPROXY\",\"sourceIP\":\"10.0.0.2\",\"sourcePort\":\"{}\",\"destinationIP\":\"93.184.216.34\",\"destinationPort\":\"443\",\"host\":\"host{i}.example.com\",\"uid\":10123}}}}",
                    1000 * i,
                    50000 * i,
                    js(&iso_time(c.started - i64::from(i) * 60000), false),
                    40000 + i
                )
            })
            .collect();
        format!(
            "{{\"downloadTotal\":9000000,\"uploadTotal\":300000,\"connections\":[{}],\"memory\":0}}",
            items.join(",")
        )
    }

    fn handle(&self, mut s: TcpStream, secret: &str, calls: &Path, sub: &Path) {
        let Some(r) = read_request(&mut s) else { return };
        let path = pct_decode(r.path());
        let origin = r.header("origin").unwrap_or("*").to_string();
        let mut cors = vec![
            ("Access-Control-Allow-Origin", origin.clone()),
            ("Vary", "Origin".to_string()),
            ("Access-Control-Allow-Private-Network", "true".to_string()),
        ];
        let send = |s: &mut TcpStream, cors: &[(&str, String)], code: u16, body: Option<String>| {
            let mut h: Vec<(&str, &str)> = cors.iter().map(|(k, v)| (*k, v.as_str())).collect();
            if body.is_some() {
                h.push(("Content-Type", "application/json"));
            }
            respond(s, "HTTP/1.1", code, &h, body.unwrap_or_default().as_bytes());
        };
        let authed = r.header("authorization") == Some(&format!("Bearer {secret}"))
            || r.param("token").as_deref() == Some(secret);
        if r.header("upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket")) {
            append_line(calls, &format!("{{\"m\":\"WS\",\"p\":{},\"q\":{}}}", js(&path, false), js(r.search(), false)));
            if !authed {
                let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\n\r\n");
                return;
            }
            return self.websocket(s, &path, r.header("sec-websocket-key").unwrap_or(""));
        }
        if r.method == "OPTIONS" {
            cors.push(("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE".into()));
            cors.push((
                "Access-Control-Allow-Headers",
                r.header("access-control-request-headers").unwrap_or("Authorization, Content-Type").to_string(),
            ));
            return send(&mut s, &cors, 204, None);
        }
        if path == "/sub.yaml" {
            let ua = r.header("user-agent").map(|u| format!(",\"ua\":{}", js(u, false))).unwrap_or_default();
            append_line(calls, &format!("{{\"m\":{},\"p\":{}{ua}}}", js(&r.method, false), js(&path, false)));
            let mut h: Vec<(&str, &str)> = cors.iter().map(|(k, v)| (*k, v.as_str())).collect();
            h.push((
                "subscription-userinfo",
                "upload=1048576; download=5242880; total=107374182400; expire=1900000000",
            ));
            h.push(("Content-Type", "text/yaml"));
            return respond(&mut s, "HTTP/1.1", 200, &h, &std::fs::read(sub).unwrap_or_default());
        }
        // proxy-group icons (`icon:` in proxy-groups), fetched by concordd (api groupicon), no secret
        if path.starts_with("/icons/") {
            append_line(calls, &format!("{{\"m\":{},\"p\":{}}}", js(&r.method, false), js(&path, false)));
            if path == "/icons/proxy.png" {
                let mut h: Vec<(&str, &str)> = cors.iter().map(|(k, v)| (*k, v.as_str())).collect();
                h.push(("Content-Type", "image/png"));
                return respond(&mut s, "HTTP/1.1", 200, &h, &ICON_PNG);
            }
            return send(&mut s, &cors, 404, Some("{\"message\":\"not found\"}".into()));
        }
        if !authed {
            return send(&mut s, &cors, 401, Some("{\"message\":\"Unauthorized\"}".into()));
        }
        let has_body = matches!(r.method.as_str(), "PUT" | "PATCH" | "POST");
        let raw = String::from_utf8_lossy(&r.body).trim().to_string();
        // the body as the mock logs it: the JSON sent, or {} when it is not JSON
        let b = if raw.starts_with('{') && raw.ends_with('}') { raw.clone() } else { "{}".into() };
        let field = |name: &str| -> Option<String> {
            let re = regex::Regex::new(&format!(r#""{name}"\s*:\s*"((?:[^"\\]|\\.)*)""#)).unwrap();
            re.captures(&b).map(|c| c[1].replace("\\\"", "\"").replace("\\\\", "\\"))
        };
        let bj = if has_body { format!(",\"b\":{b}") } else { String::new() };
        append_line(
            calls,
            &format!(
                "{{\"m\":{},\"p\":{},\"q\":{}{bj}}}",
                js(&r.method, false),
                js(&path, false),
                js(r.search(), false)
            ),
        );
        let m = r.method.as_str();
        let mut c = self.0.lock().unwrap();
        let ok = |s: &mut TcpStream, body: String| send(s, &cors, 200, Some(body));
        let msg = |s: &mut TcpStream, code: u16, text: &str| {
            send(s, &cors, code, Some(format!("{{\"message\":{}}}", js(text, false))))
        };
        let seg = |prefix: &str, suffix: &str| -> Option<String> {
            let rest = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
            (!rest.is_empty()).then(|| rest.to_string())
        };
        let is_node = |n: &str| NODES.iter().any(|(x, _, _)| *x == n);
        if m == "GET" && path == "/version" {
            return ok(&mut s, "{\"version\":\"mock-1.0\",\"meta\":true}".into());
        }
        if m == "GET" && path == "/configs" {
            return ok(&mut s, format!("{{\"mode\":{},\"log-level\":\"info\"}}", js(&c.mode, false)));
        }
        if m == "PATCH" && path == "/configs" {
            if let Some(mode) = field("mode").filter(|v| !v.is_empty()) {
                c.mode = mode;
            }
            return send(&mut s, &cors, 204, None);
        }
        if m == "GET" && path == "/proxies" {
            return ok(&mut s, format!("{{\"proxies\":{}}}", Self::proxies_json(&c)));
        }
        if let (Some(name), "GET") = (seg("/proxies/", "/delay"), m) {
            if !is_node(&name) && !c.groups.contains_key(name.as_str()) {
                return msg(&mut s, 404, "not found");
            }
            if name == "JP-02" {
                return msg(&mut s, 504, "Timeout");
            }
            return ok(&mut s, "{\"delay\":88}".into());
        }
        if let (Some(name), "PUT") = (seg("/proxies/", ""), m) {
            if !name.contains('/') {
                let pick = field("name").unwrap_or_default();
                return match c.groups.get_mut(name.as_str()) {
                    Some(g) if g.all.contains(&pick.as_str()) => {
                        g.now = pick;
                        send(&mut s, &cors, 204, None)
                    }
                    _ => msg(&mut s, 400, "bad proxy"),
                };
            }
        }
        if let (Some(name), "GET") = (seg("/group/", "/delay"), m) {
            if !name.contains('/') {
                let Some(g) = c.groups.get(name.as_str()) else { return msg(&mut s, 404, "not found") };
                let r: Vec<String> = g
                    .all
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| **n != "JP-02")
                    .map(|(i, n)| format!("{}:{}", js(n, false), 50 + i * 10))
                    .collect();
                return ok(&mut s, format!("{{{}}}", r.join(",")));
            }
        }
        if path == "/connections" && m == "GET" {
            return ok(&mut s, Self::conns_json(&c));
        }
        if path == "/connections" && m == "DELETE" {
            c.conns.clear();
            return send(&mut s, &cors, 204, None);
        }
        if let (Some(id), "DELETE") = (seg("/connections/", ""), m) {
            c.conns.retain(|i| format!("c{i}") != id);
            return send(&mut s, &cors, 204, None);
        }
        if path == "/rules" {
            return ok(&mut s, "{\"rules\":[{\"type\":\"DomainSuffix\",\"payload\":\"example.com\",\"proxy\":\"PROXY\"},{\"type\":\"GeoIP\",\"payload\":\"CN\",\"proxy\":\"DIRECT\"},{\"type\":\"Match\",\"payload\":\"\",\"proxy\":\"PROXY\"}]}".into());
        }
        let now = js(&iso_time(now_ms()), false);
        if path == "/providers/proxies" {
            return ok(&mut s, format!("{{\"providers\":{{\"sub1\":{{\"name\":\"sub1\",\"type\":\"Proxy\",\"vehicleType\":\"HTTP\",\"proxies\":[{}],\"updatedAt\":{now}}},\"default\":{{\"name\":\"default\",\"type\":\"Proxy\",\"vehicleType\":\"Compatible\",\"proxies\":[]}}}}}}", Self::node_json("HK 01", "Shadowsocks", 120)));
        }
        if let Some(rest) = path.strip_prefix("/providers/proxies/") {
            let name = rest.strip_suffix("/healthcheck").unwrap_or(rest);
            if !name.is_empty() && !name.contains('/') {
                return send(&mut s, &cors, 204, None);
            }
        }
        if path == "/providers/rules" {
            return ok(&mut s, format!("{{\"providers\":{{\"ads\":{{\"name\":\"ads\",\"behavior\":\"domain\",\"ruleCount\":1234,\"type\":\"Rule\",\"updatedAt\":{now},\"vehicleType\":\"HTTP\"}}}}}}"));
        }
        if let (Some(name), "PUT") = (seg("/providers/rules/", ""), m) {
            if !name.contains('/') {
                return send(&mut s, &cors, 204, None);
            }
        }
        msg(&mut s, 404, "no route")
    }

    /// The streams: one text frame right away, then one a second, until the client closes.
    fn websocket(&self, mut s: TcpStream, path: &str, key: &str) {
        let acc = super::b64(&super::sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()));
        let _ = s.write_all(
            format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n")
                .as_bytes(),
        );
        if !matches!(path, "/traffic" | "/memory" | "/logs" | "/connections") {
            // (the node mock opened the stream and sent nothing)
            let mut sink = [0u8; 256];
            while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
            return;
        }
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let Ok(mut rd) = s.try_clone() {
            let closed = closed.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                loop {
                    match rd.read(&mut buf) {
                        Ok(n) if n > 0 && buf[0] & 0x0f != 8 => continue,
                        _ => break,
                    }
                }
                closed.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = rd.shutdown(std::net::Shutdown::Both);
            });
        }
        let mut n: u64 = 0;
        while !closed.load(std::sync::atomic::Ordering::SeqCst) {
            n += 1;
            let msg = match path {
                "/traffic" => format!(
                    "{{\"up\":{},\"down\":{},\"upTotal\":{},\"downTotal\":{}}}",
                    1000 + n * 300,
                    40000 + (n % 5) * 9000,
                    300000 + n * 1000,
                    9000000 + n * 40000
                ),
                "/memory" => format!("{{\"inuse\":{},\"oslimit\":0}}", 48 * 1024 * 1024 + n * 1024),
                "/logs" => format!(
                    "{{\"type\":{},\"payload\":{}}}",
                    js(["info", "warning", "debug", "error"][(n % 4) as usize], false),
                    js(&format!("[TCP] 10.0.0.2:4000{} --> host{n}.example.com:443 match DomainSuffix(example.com) using PROXY[HK 01]", n % 10), false)
                ),
                _ => Self::conns_json(&self.0.lock().unwrap()),
            };
            if s.write_all(&ws_frame(msg.as_bytes())).is_err() {
                break;
            }
            for _ in 0..10 {
                if closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// A server-to-client text frame (not masked).
fn ws_frame(p: &[u8]) -> Vec<u8> {
    let mut f = vec![0x81];
    match p.len() {
        n if n < 126 => f.push(n as u8),
        n if n < 65536 => {
            f.push(126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(p);
    f
}

// ------------------------------------------------------------------ the core's probe listener

/// The core's loopback probe listener (concordd gen: `listeners: concord-probe`) for the panel
/// end-to-end test (was tests/panel/mock-probe.py): answers concordd's exit-address lookup
/// (exitip.rs) the way the core would route it, i.e. by the node selected in the mock
/// controller's PROXY group. `flags`/exitip.down makes the "node" fail. Each request line is
/// appended to `log`.
pub fn mock_probe(port: u16, token: &str, ctl: MockController, flags: &Path, log: &Path) {
    let want = format!("Basic {}", super::b64(format!("probe:{token}").as_bytes()));
    let (flags, log): (PathBuf, PathBuf) = (flags.to_path_buf(), log.to_path_buf());
    serve(port, move |mut c| {
        let mut buf = vec![0u8; 8192];
        let n = c.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        append_line(&log, req.split("\r\n").next().unwrap_or(""));
        let raw = |c: &mut TcpStream, s: &[u8]| {
            let _ = c.write_all(s);
        };
        if !req.contains(&want) {
            raw(&mut c, b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n");
        } else if flags.join("exitip.down").exists() {
            raw(&mut c, b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\n\r\ndial tcp: node unreachable");
        } else if req.starts_with("GET http://ip-api.com/json/") {
            let now = ctl.selected("PROXY");
            let ip = match now.as_str() {
                "JP-02" => "203.0.113.2",
                "US 03" => "203.0.113.3",
                "HK 01" => "203.0.113.1",
                _ => "203.0.113.42",
            };
            // json.dumps: ", " and ": " separators, non-ASCII escaped
            let body = format!(
                "{{\"status\": \"success\", \"country\": {}, \"countryCode\": \"JP\", \"city\": \"Tokyo\", \"org\": {}, \"as\": \"AS64500 X\", \"query\": \"{ip}\"}}",
                js("日本", true),
                js(&format!("Example Net {now}"), true)
            );
            raw(
                &mut c,
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        } else {
            raw(&mut c, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    });
}
