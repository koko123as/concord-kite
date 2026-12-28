//! Minimal HTTP/1.x server for the panel: 127.0.0.1 only, one thread per connection, one request
//! per connection (Connection: close, like busybox httpd + CGI did). Static files come from run/ui;
//! /cgi-bin/api is answered natively (api.rs).
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::util::Paths;

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

pub struct Response {
    pub status: &'static str,
    pub ctype: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: &'static str, ctype: &str, body: Vec<u8>) -> Response {
        Response { status, ctype: ctype.to_string(), headers: Vec::new(), body }
    }
}

const MAX_HEADER: usize = 64 * 1024;
pub const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_CONN: usize = 32;

fn read_request(s: &mut TcpStream) -> Result<Request, &'static str> {
    let mut r = BufReader::new(s.try_clone().map_err(|_| "io")?);
    let mut line = String::new();
    let mut total = 0usize;
    r.read_line(&mut line).map_err(|_| "io")?;
    total += line.len();
    let mut parts = line.trim_end().split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || !target.starts_with('/') {
        return Err("bad request");
    }
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h).map_err(|_| "io")?;
        total += n;
        if total > MAX_HEADER {
            return Err("headers too large");
        }
        let h = h.trim_end_matches(['\r', '\n']);
        if n == 0 || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        return Err("too large");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|_| "io")?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Ok(Request { method, path, query, headers, body })
}

fn write_response(s: &mut TcpStream, r: &Response, head: bool) {
    let mut h = format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n", r.status, r.ctype, r.body.len());
    for (k, v) in &r.headers {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("Connection: close\r\n\r\n");
    let _ = s.write_all(h.as_bytes());
    if !head {
        let _ = s.write_all(&r.body);
    }
    let _ = s.flush();
}

fn ctype(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html",
        "js" | "mjs" => "application/javascript",
        "css" => "text/css",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "ico" => "image/x-icon",
        "md" => "text/plain; charset=utf-8",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

fn not_found() -> Response {
    Response::new(
        "404 Not Found",
        "text/html",
        b"<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n<BODY><H1>404 Not Found</H1>\nThe requested URL was not found\n</BODY></HTML>\n".to_vec(),
    )
}

/// Static panel files from run/ui. index.html, the service worker and the manifest must never be
/// served from a cache without asking (a stale service worker pinned an old panel before
/// r8-fix30); hashed assets can be cached for good.
pub fn static_file(paths: &Paths, url: &str) -> Response {
    let rel = url.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let rel = percent_decode(rel);
    let rp = Path::new(&rel);
    if rp.components().any(|c| !matches!(c, Component::Normal(_))) {
        return not_found();
    }
    let root: PathBuf = paths.run.join("ui");
    let mut f = root.join(rp);
    if f.is_dir() {
        f = f.join("index.html");
    }
    let Ok(data) = std::fs::read(&f) else { return not_found() };
    let mut r = Response::new("200 OK", ctype(&f), data);
    let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if matches!(name, "index.html" | "sw.js" | "registerSW.js" | "manifest.webmanifest") {
        r.headers.push(("Cache-Control", "no-cache".into()));
    } else if rel.starts_with("assets/") {
        r.headers.push(("Cache-Control", "public, max-age=31536000, immutable".into()));
    }
    r
}

/// %XX and + decoding of a query value or path
/// UTF-8 text for a header value: everything but unreserved ASCII as %XX
pub fn percent_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok());
                match h {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn serve(paths: Arc<Paths>, port: u16, handler: fn(&Paths, &Request) -> Response) -> std::io::Result<()> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let live = Arc::new(AtomicUsize::new(0));
    for conn in l.incoming() {
        let Ok(mut s) = conn else { continue };
        // A:127.0.0.1 D:* (the old httpd.conf)
        if s.peer_addr().map(|a| a.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap_or(true) {
            continue;
        }
        if live.load(Ordering::SeqCst) >= MAX_CONN {
            write_response(&mut s, &Response::new("503 Service Unavailable", "text/plain", b"busy\n".to_vec()), false);
            continue;
        }
        live.fetch_add(1, Ordering::SeqCst);
        let paths = paths.clone();
        let live2 = live.clone();
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = s.set_nodelay(true);
            match read_request(&mut s) {
                Ok(req) => {
                    let resp = handler(&paths, &req);
                    write_response(&mut s, &resp, req.method == "HEAD");
                }
                Err(e) => write_response(
                    &mut s,
                    &Response::new("400 Bad Request", "text/plain", e.as_bytes().to_vec()),
                    false,
                ),
            }
            live2.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(percent_decode("a%20b+c%E6%96%B0"), "a b c新");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }
}
