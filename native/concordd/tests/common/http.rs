//! A minimal HTTP/1.x server for the test doubles (subscription server, mock core controller,
//! the core's probe listener): one thread per connection, one request per connection, the
//! response closes it. Requests are parsed just enough for the doubles: request line, headers,
//! a Content-Length body.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub struct Req {
    pub method: String,
    /// the request target as sent (path and query, or an absolute URL for a proxy request)
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// the request line and headers as received
    pub head: String,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    /// The path without the query.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
    /// "?query" or "" (URL.search)
    pub fn search(&self) -> &str {
        self.target.find('?').map(|i| &self.target[i..]).filter(|s| s.len() > 1).unwrap_or("")
    }
    /// A query parameter, percent-decoded (URLSearchParams.get).
    pub fn param(&self, name: &str) -> Option<String> {
        self.search().trim_start_matches('?').split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (pct_decode(&k.replace('+', " ")) == name).then(|| pct_decode(&v.replace('+', " ")))
        })
    }
}

/// decodeURIComponent (invalid escapes are kept as they are)
pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Reads one request (head up to the blank line, then Content-Length bytes of body). `None`
/// when the peer sent nothing parseable.
pub fn read_request(s: &mut TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 1 << 20 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut rl = lines.next()?.splitn(3, ' ');
    let (method, target, version) =
        (rl.next()?.to_string(), rl.next()?.to_string(), rl.next().unwrap_or("").to_string());
    let headers: Vec<(String, String)> =
        lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
    let mut body = buf[end + 4..].to_vec();
    let len = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    while body.len() < len {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(Req { method, target, version, headers, body, head })
}

/// Writes a complete response: status line, the headers given, Content-Length, then the body.
pub fn respond(s: &mut TcpStream, proto: &str, code: u16, headers: &[(&str, &str)], body: &[u8]) {
    let mut h = format!("{proto} {code} {}\r\n", reason(code));
    for (k, v) in headers {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()));
    let _ = s.write_all(h.as_bytes());
    let _ = s.write_all(body);
    let _ = s.flush();
}

pub fn reason(code: u16) -> &'static str {
    match code {
        101 => "Switching Protocols",
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        407 => "Proxy Authentication Required",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

/// Serves on 127.0.0.1:port until the test process ends; each connection gets its own thread
/// and is handed to `handle` (which reads the request itself, so it may also take over the
/// socket, e.g. for a websocket).
pub fn serve(port: u16, handle: impl Fn(TcpStream) + Send + Sync + 'static) {
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("bind 127.0.0.1:{port}: {e}"));
    let handle = Arc::new(handle);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let h = handle.clone();
            std::thread::spawn(move || h(s));
        }
    });
}

/// A server that stops when dropped (the listening socket is closed before `drop` returns, so
/// the port refuses connections at once): for doubles a test takes down or replaces midway.
pub struct Server {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // wake the accept loop; it sees the flag and drops the listener
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// `serve` that can be taken down: the server lives until the returned handle is dropped.
pub fn serve_until_drop(port: u16, handle: impl Fn(TcpStream) + Send + Sync + 'static) -> Server {
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("bind 127.0.0.1:{port}: {e}"));
    let handle = Arc::new(handle);
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let thread = std::thread::spawn(move || {
        for s in l.incoming() {
            if st.load(Ordering::SeqCst) {
                break;
            }
            let Ok(s) = s else { continue };
            let h = handle.clone();
            std::thread::spawn(move || h(s));
        }
    });
    Server { port, stop, thread: Some(thread) }
}

/// The files of `dir` over HTTP/1.0, GET only, 404 for anything else (what the tests used
/// `python3 -m http.server` for: Geo databases, proxy-group icons).
pub fn static_files(port: u16, dir: &Path) -> Server {
    let dir = dir.to_path_buf();
    serve_until_drop(port, move |mut s| {
        let Some(r) = read_request(&mut s) else { return };
        let rel = pct_decode(r.path().trim_start_matches('/'));
        let file = (!rel.split('/').any(|c| c == "..")).then(|| dir.join(&rel)).filter(|p| p.is_file());
        match (r.method.as_str(), file) {
            ("GET" | "HEAD", Some(f)) => {
                let body = std::fs::read(&f).unwrap_or_default();
                let body = if r.method == "HEAD" { Vec::new() } else { body };
                respond(&mut s, "HTTP/1.0", 200, &[("Content-Type", "application/octet-stream")], &body)
            }
            ("GET" | "HEAD", None) => respond(&mut s, "HTTP/1.0", 404, &[("Content-Type", "text/html")], b"not found"),
            _ => respond(&mut s, "HTTP/1.0", 501, &[], b""),
        }
    })
}

/// A JSON string literal; `ascii` escapes everything above 0x7e like Python's json.dumps.
pub fn js(s: &str, ascii: bool) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || (ascii && (c as u32) > 0x7e) => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    o.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Date.toISOString() for a time in milliseconds since the epoch.
pub fn iso_time(ms: i64) -> String {
    let (secs, milli) = (ms.div_euclid(1000), ms.rem_euclid(1000));
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil from days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}
