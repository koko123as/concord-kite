//! Minimal HTTP/1.x server for the panel: 127.0.0.1 only, one thread per connection, one request
//! per connection (Connection: close, like busybox httpd + CGI did). Static files come from run/ui;
//! /cgi-bin/api is answered natively (api.rs).
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    /// How long the answer is held back (a wrong token: api.rs access). The wait happens after the
    /// connection's MAX_CONN slot is given back (bughunt2 #8), under MAX_HELD instead.
    pub delay: Duration,
    /// The answer to a HEAD: written with every header of the full answer (its Content-Length
    /// included) and no body, as Go's net/http does for NetProxy (httpapi/panel.go:56
    /// http.ServeContent). Set by handle_conn / read_request from the request's method, so a
    /// refusal of a HEAD (405, 401, 413...) carries no body either.
    pub head_only: bool,
}

impl Response {
    pub fn new(status: &'static str, ctype: &str, body: Vec<u8>) -> Response {
        Response {
            status,
            ctype: ctype.to_string(),
            headers: Vec::new(),
            body,
            delay: Duration::ZERO,
            head_only: false,
        }
    }
}

/// Request line plus headers, all of them (NetProxy: MaxHeaderBytes 16 KiB, httpapi/server.go:159)
const MAX_HEADER: usize = 16 * 1024;
pub const MAX_BODY: usize = 16 * 1024 * 1024;
/// The API's one path (every other path is a static panel file)
pub const API_PATH: &str = "/cgi-bin/api";
/// Connection threads at most (r13 http-review #2: was 32, all of them open to a client that
/// sent nothing). Inside it the two phases any local app can hold without the token have caps of
/// their own, so the rest is always left for the panel's API requests: MAX_HEAD connections
/// still sending their request line and headers (the oldest is closed for a new one) and
/// MAX_STATIC static-file answers being written.
const MAX_CONN: usize = 64;
/// Connections in their header phase at most; a new connection past it closes the oldest one
/// still in that phase ([`HeadSlot`]), so idle connections cannot keep the panel out
const MAX_HEAD: usize = 32;
/// Static panel files being answered at once at most; past it 503 + Retry-After (a client that
/// reads a big file slowly holds one of these, never an API request's room)
const MAX_STATIC: usize = 24;
static STATIC: AtomicUsize = AtomicUsize::new(0);
/// Held-back answers (a wrong token) waiting out their delay outside the MAX_CONN slots, at most;
/// while full, api.rs answers a wrong token with 503 at once (r13 http-review #1: the right token
/// is compared first and always let through; bughunt2 #8)
const MAX_HELD: usize = 32;
static HELD: AtomicUsize = AtomicUsize::new(0);
/// 503 busy answers (written, then lingered) on their own threads, at most; past it a
/// connection is closed unanswered as before (bughunt2 #8)
const MAX_BUSY: usize = 8;

/// Whether the held-back answers are at their cap (api.rs access, after a wrong token)
pub fn held_full() -> bool {
    HELD.load(Ordering::SeqCst) >= MAX_HELD
}

/// A counted slot, given back however its holder ends
struct Release<T: std::ops::Deref<Target = AtomicUsize>>(T);
impl<T: std::ops::Deref<Target = AtomicUsize>> Drop for Release<T> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
/// Time for the request line and headers, and for the whole request with its body, counted from
/// the connection's start (NetProxy ReadHeaderTimeout 5 s / ReadTimeout 15 s, server.go:159); a
/// client that trickles one byte every few seconds no longer holds a connection slot for ever.
const HEADER_TIME: Duration = Duration::from_secs(5);
const REQUEST_TIME: Duration = Duration::from_secs(15);
/// Writing the answer (r13 http-review #2): not one deadline for the whole answer (30 s before,
/// however small it was, so a client that stopped reading held its slot that long) but a
/// minimum rate: by WRITE_GRACE + bytes / WRITE_MIN_RATE after the start every byte so far must
/// be out. NetProxy sets fixed write deadlines (15 s for an icon, httpapi/apps.go:136; 1 min for
/// a panel file, httpapi/panel.go:55) and has no connection cap; here the slots are capped, so a
/// slow reader must not keep one longer than its answer needs at a modest rate.
const WRITE_GRACE: Duration = Duration::from_secs(5);
const WRITE_MIN_RATE: u64 = 32 * 1024;

/// When the first `n` bytes of an answer written from `start` must be out
fn write_deadline(start: Instant, n: usize) -> Instant {
    start + WRITE_GRACE + Duration::from_millis((n as u64).saturating_mul(1000) / WRITE_MIN_RATE)
}

/// The panel's port, fixed once when `serve` binds it (r13 http-review #8: the Host / Origin
/// check used to read WEB_PORT again on every request, untruncated, while the listener took it
/// `as u16`); 0 before (tests, the CLI): api.rs then reads it the same way serve does (web::port).
static PORT: AtomicU16 = AtomicU16::new(0);

/// The port `serve` listens on, once it is listening
pub fn serving_port() -> Option<u16> {
    Some(PORT.load(Ordering::SeqCst)).filter(|&p| p != 0)
}

/// A connection in its header phase (request line and headers not all read yet), registered so
/// a new connection can close the oldest one when MAX_HEAD are waiting (r13 http-review #2: 32
/// connections that send nothing used to hold every slot for HEADER_TIME, again and again). A
/// panel request sends its headers at once, so the oldest waiting one is never it. Given back
/// when its headers are read or the connection ends, however that happens.
struct HeadSlot(u64);

struct Heads {
    next: u64,
    conns: VecDeque<(u64, TcpStream)>,
}

static HEADS: Mutex<Heads> = Mutex::new(Heads { next: 0, conns: VecDeque::new() });

fn heads() -> std::sync::MutexGuard<'static, Heads> {
    HEADS.lock().unwrap_or_else(|e| e.into_inner())
}

impl HeadSlot {
    /// None: the socket could not be shared (out of descriptors); the connection is dropped
    fn register(s: &TcpStream) -> Option<HeadSlot> {
        let c = s.try_clone().ok()?;
        let mut h = heads();
        while h.conns.len() >= MAX_HEAD {
            match h.conns.pop_front() {
                // its read fails at once: the thread ends without an answer (like a timeout)
                Some((_, old)) => {
                    let _ = old.shutdown(std::net::Shutdown::Both);
                }
                None => break,
            }
        }
        let id = h.next;
        h.next += 1;
        h.conns.push_back((id, c));
        Some(HeadSlot(id))
    }
}

impl Drop for HeadSlot {
    fn drop(&mut self) {
        let mut h = heads();
        if let Some(i) = h.conns.iter().position(|(id, _)| *id == self.0) {
            h.conns.remove(i);
        }
    }
}

/// A static answer's slot (MAX_STATIC), None when they are all taken
fn take_static() -> Option<Release<&'static AtomicUsize>> {
    take_slot(&STATIC, MAX_STATIC)
}

/// One of `max` slots counted in `c`, given back on drop; None when all are taken
fn take_slot(c: &'static AtomicUsize, max: usize) -> Option<Release<&'static AtomicUsize>> {
    if c.fetch_add(1, Ordering::SeqCst) >= max {
        c.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    Some(Release(c))
}

/// Why a request could not be read, with the answer it gets (None: the connection is dropped).
#[derive(Debug, PartialEq)]
pub enum ReadErr {
    /// the peer went away or the socket failed
    Io,
    /// 400: no request line, bad Content-Length
    Bad(&'static str),
    /// 408: the header or request deadline passed
    Timeout,
    /// 411: Transfer-Encoding (chunked) bodies are not read (API-8: they used to be taken as empty,
    /// so a chunked POST of rules / script emptied them and answered ok)
    LengthRequired,
    /// 413: body over MAX_BODY
    TooLarge,
    /// 431: request line and headers over MAX_HEADER
    HeaderTooLarge,
}

impl ReadErr {
    pub(crate) fn answer(&self) -> Option<Response> {
        let (st, m): (&'static str, &str) = match self {
            ReadErr::Io => return None,
            ReadErr::Bad(m) => ("400 Bad Request", *m),
            ReadErr::Timeout => ("408 Request Timeout", "request timeout"),
            ReadErr::LengthRequired => ("411 Length Required", "chunked bodies are not supported, send Content-Length"),
            ReadErr::TooLarge => ("413 Payload Too Large", "too large"),
            ReadErr::HeaderTooLarge => ("431 Request Header Fields Too Large", "headers too large"),
        };
        Some(Response::new(st, "text/plain", format!("{m}\n").into_bytes()))
    }
}

fn io_err(e: std::io::Error) -> ReadErr {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ReadErr::Timeout,
        _ => ReadErr::Io,
    }
}

/// One `read` that gives up at `deadline` (the socket's read timeout is what is left of it).
fn read_until(s: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Result<usize, ReadErr> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(ReadErr::Timeout);
    }
    let _ = s.set_read_timeout(Some(left));
    loop {
        match s.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err(e)),
        }
    }
}

/// Request line and headers (no body yet): at most MAX_HEADER bytes, within HEADER_TIME. Also
/// what was read past the blank line (the start of the body).
pub fn read_head(s: &mut TcpStream, start: Instant) -> Result<(Request, Vec<u8>), ReadErr> {
    let deadline = start + HEADER_TIME;
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(e) = head_end(&buf) {
            break e;
        }
        if buf.len() >= MAX_HEADER {
            return Err(ReadErr::HeaderTooLarge);
        }
        let want = chunk.len().min(MAX_HEADER + 4 - buf.len());
        let n = read_until(s, &mut chunk[..want], deadline)?;
        if n == 0 {
            return Err(if buf.is_empty() { ReadErr::Io } else { ReadErr::Bad("bad request") });
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if end.0 > MAX_HEADER {
        return Err(ReadErr::HeaderTooLarge);
    }
    let rest = buf.split_off(end.1);
    let req = parse_head(&String::from_utf8_lossy(&buf[..end.0]))?;
    Ok((req, rest))
}

/// (end of the last header line, start of the body): the first blank line, CRLF or bare LF
fn head_end(b: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while let Some(p) = b[i..].iter().position(|&c| c == b'\n') {
        let nl = i + p;
        // the line after this LF is empty: "\n\n" or "\n\r\n"
        if b.get(nl + 1) == Some(&b'\n') {
            return Some((nl, nl + 2));
        }
        if b.get(nl + 1) == Some(&b'\r') && b.get(nl + 2) == Some(&b'\n') {
            return Some((nl, nl + 3));
        }
        i = nl + 1;
    }
    None
}

fn parse_head(h: &str) -> Result<Request, ReadErr> {
    let mut lines = h.split('\n').map(|l| l.trim_end_matches('\r'));
    let line = lines.next().unwrap_or("");
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || !target.starts_with('/') {
        return Err(ReadErr::Bad("bad request"));
    }
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Ok(Request { method, path, query, headers, body: Vec::new() })
}

/// The body's length from the headers: a Transfer-Encoding is refused (411), Content-Length must
/// be plain digits and agree with any other Content-Length (400), at most MAX_BODY (413)
pub fn body_len(req: &Request) -> Result<usize, ReadErr> {
    if req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding")) {
        return Err(ReadErr::LengthRequired);
    }
    let mut len: Option<usize> = None;
    for (_, v) in req.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
        // "1, 1" from a proxy that merged two equal headers is the same length
        for part in v.split(',').map(str::trim) {
            if part.is_empty() || part.len() > 12 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadErr::Bad("bad content-length"));
            }
            let n: usize = part.parse().map_err(|_| ReadErr::Bad("bad content-length"))?;
            if len.is_some_and(|l| l != n) {
                return Err(ReadErr::Bad("bad content-length"));
            }
            len = Some(n);
        }
    }
    let len = len.unwrap_or(0);
    if len > MAX_BODY {
        return Err(ReadErr::TooLarge);
    }
    Ok(len)
}

/// The body (`len` bytes, `pre` already read with the headers), read as it arrives (nothing is
/// allocated ahead for bytes that may never come), within REQUEST_TIME from the start.
pub fn read_body(s: &mut TcpStream, pre: Vec<u8>, len: usize, start: Instant) -> Result<Vec<u8>, ReadErr> {
    let deadline = start + REQUEST_TIME;
    let mut body = pre;
    body.truncate(len);
    let mut chunk = [0u8; 16 * 1024];
    while body.len() < len {
        let want = chunk.len().min(len - body.len());
        let n = read_until(s, &mut chunk[..want], deadline)?;
        if n == 0 {
            return Err(ReadErr::Io);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

/// What is read and dropped after a refusal, at most (bughunt #10)
const LINGER_BYTES: usize = 64 * 1024;
const LINGER_TIME: Duration = Duration::from_millis(500);

/// After a refused request's answer: the write side is closed and what the client is still
/// sending (the body that was never read: 401/405/411/413/400/408/431) is read and dropped, at
/// most LINGER_BYTES within LINGER_TIME, until the client closes its side. Closing with unread
/// bytes in the receive queue makes the kernel send a reset, and the client may lose the answer
/// to it (a 411/413/400 used to go out and be reset at once). NetProxy gets this from Go's
/// net/http: an unread body up to 256 KiB is discarded and a closing connection does
/// closeWriteAndWait (CloseWrite, then a 500 ms wait) so the answer is not lost to a reset.
fn linger(s: &mut TcpStream) {
    let _ = s.shutdown(std::net::Shutdown::Write);
    let deadline = Instant::now() + LINGER_TIME;
    let mut left = LINGER_BYTES;
    let mut chunk = [0u8; 8192];
    while left > 0 {
        match read_until(s, &mut chunk[..left.min(8192)], deadline) {
            Ok(0) | Err(_) => return,
            Ok(n) => left = left.saturating_sub(n),
        }
    }
}

/// Whole request: headers, then `gate` (the access checks, before any body byte is read or
/// allocated: API-1), then the body. Err(answer) when it must not reach the handler; its body is
/// then never read (handle_conn lingers after the answer instead).
fn read_request(
    s: &mut TcpStream,
    paths: &Paths,
    gate: fn(&Paths, &Request) -> Option<Response>,
    head_slot: Option<HeadSlot>,
) -> Result<Request, Option<Response>> {
    let start = Instant::now();
    let head_read = read_head(s, start);
    // the header phase is over, however it ended (r13 http-review #2)
    drop(head_slot);
    let (mut req, pre) = head_read.map_err(|e| e.answer())?;
    // a refusal of a HEAD is headers only too (r12: NetProxy's net/http never writes a body to HEAD)
    let head = req.method == "HEAD";
    let mark = |r: Option<Response>| r.map(|r| Response { head_only: head, ..r });
    if let Some(r) = gate(paths, &req) {
        return Err(mark(Some(r)));
    }
    let len = body_len(&req).map_err(|e| mark(e.answer()))?;
    req.body = read_body(s, pre, len, start).map_err(|e| mark(e.answer()))?;
    Ok(req)
}

/// The answer, at no less than the minimum rate ([`write_deadline`]: a client that stops reading
/// a big answer no longer holds its thread and connection slot). `head` or `r.head_only`: the headers alone, with the
/// Content-Length the body would have (the answer to a HEAD).
fn write_response(s: &mut TcpStream, r: &Response, head: bool) {
    let head = head || r.head_only;
    let mut h = format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n", r.status, r.ctype, r.body.len());
    for (k, v) in &r.headers {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("Connection: close\r\n\r\n");
    let start = Instant::now();
    let mut done = 0usize;
    let mut put = |mut b: &[u8]| -> bool {
        while !b.is_empty() {
            let part = b.len().min(64 * 1024);
            let left = write_deadline(start, done + part).saturating_duration_since(Instant::now());
            if left.is_zero() || s.set_write_timeout(Some(left)).is_err() {
                return false;
            }
            match s.write(&b[..part]) {
                Ok(0) => return false,
                Ok(n) => {
                    b = &b[n..];
                    done += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    };
    if put(h.as_bytes()) && !head {
        put(&r.body);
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
    let rel = path_decode(rel);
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

/// %XX and + decoding of a query value (form encoding: `+` is a space)
pub fn percent_decode(s: &str) -> String {
    decode(s, true)
}

/// %XX decoding of a URL path: `+` stays `+` (r13 http-review #7: a static file named with a `+`
/// was looked for with a space and answered 404). NetProxy serves its panel from Go's
/// r.URL.Path (httpapi/panel.go:21), which net/url unescapes in path mode, where `+` is itself.
pub fn path_decode(s: &str) -> String {
    decode(s, false)
}

fn decode(s: &str, plus_is_space: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' if plus_is_space => out.push(b' '),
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

/// `gate` answers a request whose headers fail the access checks before its body is read (api.rs
/// gate); `handler` answers the rest.
pub fn serve(
    paths: Arc<Paths>,
    port: u16,
    gate: fn(&Paths, &Request) -> Option<Response>,
    handler: fn(&Paths, &Request) -> Response,
) -> std::io::Result<()> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    PORT.store(port, Ordering::SeqCst);
    let live = Arc::new(AtomicUsize::new(0));
    let busy = Arc::new(AtomicUsize::new(0));
    for conn in l.incoming() {
        let Ok(s) = conn else { continue };
        // A:127.0.0.1 D:* (the old httpd.conf)
        if s.peer_addr().map(|a| a.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap_or(true) {
            continue;
        }
        if live.load(Ordering::SeqCst) >= MAX_CONN {
            refuse_busy(s, &busy);
            continue;
        }
        let Some(head) = HeadSlot::register(&s) else { continue };
        live.fetch_add(1, Ordering::SeqCst);
        // the slot is given back however the thread ends, and also when it never starts: the
        // guards move into the closure, which is dropped when the spawn fails
        let release = Release(live.clone());
        let paths = paths.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            let mut s = s;
            let _ = s.set_nodelay(true);
            let held = serve_conn(&mut s, &paths, gate, handler, Some(head));
            // a held-back answer waits out its delay with the slot already given back (bughunt2 #8)
            drop(release);
            if let Some(r) = held {
                answer_held(&mut s, &r);
            }
        });
        // r13 http-review #4: std::thread::spawn panicked when no thread could be made (RLIMIT_NPROC,
        // memory), and a panic aborts the daemon (panic = "abort"); now that connection is closed
        // unanswered and the server goes on. (NetProxy: a goroutine per connection, Go's net/http
        // Server.Serve, which has no such failure to handle.)
        if let Err(e) = spawned {
            eprintln!("concordd: panel connection dropped, no thread: {e}");
        }
    }
    Ok(())
}

/// One connection's request and answer. Some(answer): an answer with a delay, not yet written;
/// the caller gives its connection slot back and then calls [`answer_held`].
#[cfg(test)]
fn handle_conn(
    s: &mut TcpStream,
    paths: &Paths,
    gate: fn(&Paths, &Request) -> Option<Response>,
    handler: fn(&Paths, &Request) -> Response,
) -> Option<Response> {
    serve_conn(s, paths, gate, handler, None)
}

/// [`handle_conn`] with the connection's header-phase slot, given back once its headers are read
fn serve_conn(
    s: &mut TcpStream,
    paths: &Paths,
    gate: fn(&Paths, &Request) -> Option<Response>,
    handler: fn(&Paths, &Request) -> Response,
    head_slot: Option<HeadSlot>,
) -> Option<Response> {
    match read_request(s, paths, gate, head_slot) {
        Ok(req) => {
            let head = req.method == "HEAD";
            // a static answer holds one of MAX_STATIC while it is made and written; all taken:
            // 503 at once, so slow readers of panel files never take an API request's room
            let _static = if req.path != API_PATH {
                match take_static() {
                    Some(g) => Some(g),
                    None => {
                        write_response(s, &busy_response(), head);
                        linger(s);
                        return None;
                    }
                }
            } else {
                None
            };
            let mut resp = handler(paths, &req);
            resp.head_only |= head;
            if !resp.delay.is_zero() {
                return Some(resp);
            }
            write_response(s, &resp, head);
            // r13 http-review #5: the answer used to be followed by a plain close, and bytes the
            // client sent past its request (a pipelined request, more than its Content-Length)
            // made the kernel reset the connection, so the client could lose the answer. Now as
            // after a refusal: write side closed, the rest drained (bounded). NetProxy gets this
            // from Go's net/http closeWriteAndWait on every closing connection.
            linger(s);
        }
        Err(Some(r)) => {
            if !r.delay.is_zero() {
                return Some(r);
            }
            write_response(s, &r, false);
            linger(s);
        }
        Err(None) => {}
    }
    None
}

/// A held-back answer (a wrong token's 401): counted under MAX_HELD, not MAX_CONN, while it waits
/// out its delay; then written and lingered like any refusal. NetProxy answers a wrong secret at
/// once (httpapi/server.go:321-324) and has no connection cap; the 1 s wait against guessing is
/// this project's and no longer costs a connection slot (bughunt2 #8).
fn answer_held(s: &mut TcpStream, r: &Response) {
    HELD.fetch_add(1, Ordering::SeqCst);
    let _held = Release(&HELD);
    std::thread::sleep(r.delay);
    write_response(s, r, false);
    linger(s);
}

/// All MAX_CONN slots taken: 503 with Retry-After on a thread of its own (at most MAX_BUSY), the
/// request never read; the answer is written, the write side closed and what the client sends
/// drained ([`linger`]) so the 503 is not lost to a reset. Past MAX_BUSY the connection is closed
/// unanswered. NetProxy has no cap of its own (Go net/http, httpapi/server.go:159-161); its
/// refusals get Go's closeWriteAndWait, which linger follows (bughunt2 #8).
fn refuse_busy(s: TcpStream, busy: &Arc<AtomicUsize>) {
    if busy.fetch_add(1, Ordering::SeqCst) >= MAX_BUSY {
        busy.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let slot = Release(busy.clone());
    let mut s = s;
    // (r13 http-review #4: no thread, no answer; the slot goes back with the dropped closure)
    let _ = std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        answer_busy(&mut s);
    });
}

fn busy_response() -> Response {
    let mut r = Response::new("503 Service Unavailable", "text/plain", b"busy\n".to_vec());
    r.headers.push(("Retry-After", "1".into()));
    r
}

fn answer_busy(s: &mut TcpStream) {
    write_response(s, &busy_response(), false);
    linger(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(percent_decode("a%20b+c%E6%96%B0"), "a b c新");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
        // r13 http-review #7: a path keeps its `+` (Go net/url path unescaping, NetProxy
        // httpapi/panel.go:21 r.URL.Path); %2B is a `+` too
        assert_eq!(path_decode("assets/a+b%20c%2B.js"), "assets/a+b c+.js");
    }

    #[test]
    fn static_file_with_a_plus_in_its_name() {
        // r13 http-review #7: looked for with a space before, so 404
        let d = std::env::temp_dir().join(format!("concordd-r13-plus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("run/ui/assets")).unwrap();
        std::fs::write(d.join("run/ui/assets/c++.js"), b"x").unwrap();
        let p = Paths { dir: d.clone(), run: d.join("run"), ..Paths::from_env() };
        assert_eq!(static_file(&p, "/assets/c++.js").status, "200 OK");
        assert_eq!(static_file(&p, "/assets/c%2B%2B.js").status, "200 OK");
        assert_eq!(static_file(&p, "/assets/c  .js").status, "404 Not Found");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn idle_connections_give_way_to_new_ones() {
        // r13 http-review #2: MAX_HEAD connections that send nothing no longer hold every slot:
        // a new one closes the oldest still in its header phase (NetProxy has no cap, Go
        // net/http; ReadHeaderTimeout 5 s, httpapi/server.go:159). HEADS is shared: only this
        // test registers.
        let mut idle = Vec::new();
        for _ in 0..MAX_HEAD {
            let (c, s) = pair();
            let slot = HeadSlot::register(&s).unwrap();
            idle.push((c, s, slot));
        }
        let (_c, s) = pair();
        let newest = HeadSlot::register(&s).unwrap();
        // the oldest's server side was shut down: its client reads the end at once
        let (c0, _, _) = &mut idle[0];
        c0.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 1];
        assert_eq!(c0.read(&mut b).unwrap(), 0);
        // the second oldest is still open
        let (c1, _, _) = &mut idle[1];
        c1.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        assert!(c1.read(&mut b).is_err());
        assert_eq!(heads().conns.len(), MAX_HEAD);
        // a slot is given back when its headers are read (dropped)
        drop(newest);
        assert_eq!(heads().conns.len(), MAX_HEAD - 1);
        drop(idle);
        assert!(heads().conns.is_empty());
    }

    #[test]
    fn static_answers_are_capped() {
        // r13 http-review #2: slow readers of panel files hold at most MAX_STATIC slots (past it a
        // static request gets busy_response at once, serve_conn); the API is not counted there.
        // A counter of its own: STATIC is shared with the tests that serve static files.
        static C: AtomicUsize = AtomicUsize::new(0);
        let held: Vec<_> = std::iter::from_fn(|| take_slot(&C, MAX_STATIC)).take(MAX_STATIC + 5).collect();
        assert_eq!(held.len(), MAX_STATIC);
        assert!(take_slot(&C, MAX_STATIC).is_none());
        drop(held);
        assert_eq!(C.load(Ordering::SeqCst), 0);
        assert!(take_slot(&C, MAX_STATIC).is_some());
        // the caps leave room for the API inside MAX_CONN
        const { assert!(MAX_HEAD + MAX_STATIC < MAX_CONN) };
        let b = busy_response();
        assert!(b.status.starts_with("503 ") && b.headers.iter().any(|h| h.0 == "Retry-After"));
    }

    #[test]
    fn answer_survives_bytes_past_the_request() {
        // r13 http-review #5: a client that sent more than its request (a pipelined second one)
        // used to have the answer reset by the close; now the write side is closed and the rest
        // drained first, as after a refusal
        let d = std::env::temp_dir().join(format!("concordd-r13-extra-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("run/ui")).unwrap();
        std::fs::write(d.join("run/ui/index.html"), vec![b'p'; 200 * 1024]).unwrap();
        let p = Paths { dir: d.clone(), run: d.join("run"), ..Paths::from_env() };
        let (mut c, mut s) = pair();
        let mut req = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:9091\r\n\r\n".to_vec();
        req.extend_from_slice(&[b'x'; 32 * 1024]);
        c.write_all(&req).unwrap();
        let srv = std::thread::spawn(move || handle_conn(&mut s, &p, crate::api::gate, crate::api::handle));
        // the client reads slowly at first, then closes its side
        std::thread::sleep(Duration::from_millis(100));
        let _ = c.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        let r = c.read_to_end(&mut got);
        assert!(srv.join().unwrap().is_none());
        assert!(r.is_ok(), "{r:?}");
        let (h, body) = split_answer(&got);
        assert!(h.starts_with("HTTP/1.1 200 "), "{h}");
        assert_eq!(body.len(), 200 * 1024);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn write_deadline_is_a_minimum_rate() {
        // r13 http-review #2: a small answer to a client that stops reading is given up after
        // WRITE_GRACE, not 30 s; a big one gets time in proportion to its size
        let t = Instant::now();
        assert_eq!(write_deadline(t, 0), t + WRITE_GRACE);
        assert_eq!(write_deadline(t, 64 * 1024), t + WRITE_GRACE + Duration::from_secs(2));
        assert_eq!(write_deadline(t, 16 * 1024 * 1024), t + WRITE_GRACE + Duration::from_secs(512));
    }

    /// a connected pair: (client, server side)
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (c, s)
    }

    fn req_with(h: &[(&str, &str)]) -> Request {
        Request {
            method: "POST".into(),
            path: "/cgi-bin/api".into(),
            query: String::new(),
            headers: h.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn head_then_body_split_anywhere() {
        let (mut c, mut s) = pair();
        c.write_all(
            b"POST /cgi-bin/api?a=rules&id=pa HTTP/1.1\r\nHost: 127.0.0.1:9091\r\nContent-Length: 11\r\n\r\nhello",
        )
        .unwrap();
        let t0 = Instant::now();
        let (req, pre) = read_head(&mut s, t0).unwrap();
        assert_eq!(
            (req.method.as_str(), req.path.as_str(), req.query.as_str()),
            ("POST", "/cgi-bin/api", "a=rules&id=pa")
        );
        assert_eq!(req.header("host"), Some("127.0.0.1:9091"));
        // what came with the headers (all of it or part, as the segments fell) starts the body
        assert!(b"hello".starts_with(&pre), "{pre:?}");
        c.write_all(b" world").unwrap();
        assert_eq!(read_body(&mut s, pre, body_len(&req).unwrap(), t0).unwrap(), b"hello world");
        // bare LF line ends too
        let (mut c, mut s) = pair();
        c.write_all(b"GET / HTTP/1.0\nHost: x\n\n").unwrap();
        let (req, pre) = read_head(&mut s, Instant::now()).unwrap();
        assert_eq!((req.path.as_str(), pre.len()), ("/", 0));
    }

    #[test]
    fn header_bytes_capped_in_total() {
        // one endless line (no LF): refused at MAX_HEADER, not read into memory without end
        let (mut c, mut s) = pair();
        let w = std::thread::spawn(move || {
            let junk = vec![b'a'; MAX_HEADER + 8192];
            let _ = c.write_all(b"GET /");
            let _ = c.write_all(&junk);
            c
        });
        assert_eq!(read_head(&mut s, Instant::now()).err(), Some(ReadErr::HeaderTooLarge));
        drop(w.join());
        // many short headers adding up
        let (mut c, mut s) = pair();
        let w = std::thread::spawn(move || {
            let _ = c.write_all(b"GET / HTTP/1.1\r\n");
            for i in 0..2000 {
                if c.write_all(format!("X-H{i}: 0123456789\r\n").as_bytes()).is_err() {
                    break;
                }
            }
            c
        });
        assert_eq!(read_head(&mut s, Instant::now()).err(), Some(ReadErr::HeaderTooLarge));
        drop(w.join());
    }

    #[test]
    fn deadlines() {
        // nothing sent and the header time used up: 408 at once, not after a 30 s read timeout
        let (_c, mut s) = pair();
        let t0 = Instant::now();
        assert_eq!(read_head(&mut s, t0 - HEADER_TIME).err(), Some(ReadErr::Timeout));
        assert!(t0.elapsed() < Duration::from_secs(1));
        // a short wait left: the read gives up at the deadline
        let (_c, mut s) = pair();
        let t0 = Instant::now();
        let mut b = [0u8; 8];
        assert_eq!(read_until(&mut s, &mut b, t0 + Duration::from_millis(200)).err(), Some(ReadErr::Timeout));
        assert!(t0.elapsed() < Duration::from_secs(2));
        // a body that stops coming: 408 at the request deadline
        let (mut c, mut s) = pair();
        c.write_all(b"abc").unwrap();
        let t0 = Instant::now();
        assert_eq!(
            read_body(&mut s, Vec::new(), 10, t0 - REQUEST_TIME + Duration::from_millis(200)).err(),
            Some(ReadErr::Timeout)
        );
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(ReadErr::Timeout.answer().unwrap().status, "408 Request Timeout");
    }

    #[test]
    fn body_length_rules() {
        // API-8: chunked is refused (it was read as an empty body), never taken as empty
        let r = req_with(&[("Transfer-Encoding", "chunked")]);
        assert_eq!(body_len(&r), Err(ReadErr::LengthRequired));
        assert_eq!(ReadErr::LengthRequired.answer().unwrap().status, "411 Length Required");
        let r = req_with(&[("Content-Length", "5"), ("transfer-encoding", "gzip, chunked")]);
        assert_eq!(body_len(&r), Err(ReadErr::LengthRequired));
        for bad in ["+5", "5x", "-1", "", " ", "0x10", "1, 2", "99999999999999999999"] {
            assert_eq!(
                body_len(&req_with(&[("Content-Length", bad)])),
                Err(ReadErr::Bad("bad content-length")),
                "{bad:?}"
            );
        }
        assert_eq!(
            body_len(&req_with(&[("Content-Length", "3"), ("content-length", "4")])),
            Err(ReadErr::Bad("bad content-length"))
        );
        assert_eq!(body_len(&req_with(&[("Content-Length", "3, 3")])), Ok(3));
        assert_eq!(body_len(&req_with(&[("Content-Length", "3"), ("Content-Length", "3")])), Ok(3));
        assert_eq!(body_len(&req_with(&[])), Ok(0));
        let big = (MAX_BODY + 1).to_string();
        assert_eq!(body_len(&req_with(&[("Content-Length", &big)])), Err(ReadErr::TooLarge));
        assert_eq!(body_len(&req_with(&[("Content-Length", &MAX_BODY.to_string())])), Ok(MAX_BODY));
    }

    fn refuse(_: &Paths, r: &Request) -> Option<Response> {
        (r.header("X-Token") != Some("t")).then(|| Response::new("401 Unauthorized", "text/plain", b"no\n".to_vec()))
    }

    #[test]
    fn gate_before_the_body() {
        // API-1: a 16 MiB Content-Length without a token is answered from the headers alone:
        // nothing is waited for or allocated for the body
        let p = Paths::from_env();
        let (mut c, mut s) = pair();
        c.write_all(
            format!("POST /cgi-bin/api?a=rules HTTP/1.1\r\nHost: h\r\nContent-Length: {MAX_BODY}\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let t0 = Instant::now();
        let e = read_request(&mut s, &p, refuse, None).err().unwrap().unwrap();
        assert_eq!(e.status, "401 Unauthorized");
        assert!(t0.elapsed() < Duration::from_secs(2));
        // with the token the body is read
        let (mut c, mut s) = pair();
        c.write_all(b"POST /x HTTP/1.1\r\nX-Token: t\r\nContent-Length: 2\r\n\r\nok").unwrap();
        let r = read_request(&mut s, &p, refuse, None).ok().unwrap();
        assert_eq!(r.body, b"ok");
        // a chunked body with the token: 411, the handler never sees it
        let (mut c, mut s) = pair();
        c.write_all(b"POST /x HTTP/1.1\r\nX-Token: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").unwrap();
        let e = read_request(&mut s, &p, refuse, None).err().unwrap().unwrap();
        assert_eq!(e.status, "411 Length Required");
        // a peer that connects and goes away: no answer at all
        let (c, mut s) = pair();
        drop(c);
        assert!(read_request(&mut s, &p, refuse, None).err().unwrap().is_none());
    }

    #[test]
    fn static_path_post_refused_before_the_body() {
        // bughunt #1: the real gate (api.rs) on a non-API path: a 16 MiB POST is answered 405 on
        // the headers, nothing waited for or read
        let p = Paths::from_env();
        let (mut c, mut s) = pair();
        c.write_all(format!("POST /index.html HTTP/1.1\r\nHost: h\r\nContent-Length: {MAX_BODY}\r\n\r\n").as_bytes())
            .unwrap();
        let t0 = Instant::now();
        let e = read_request(&mut s, &p, crate::api::gate, None).err().unwrap().unwrap();
        assert_eq!(e.status, "405 Method Not Allowed");
        assert!(t0.elapsed() < Duration::from_secs(2));
        // a GET with a body: 413, equally on the headers
        let (mut c, mut s) = pair();
        c.write_all(format!("GET / HTTP/1.1\r\nContent-Length: {MAX_BODY}\r\n\r\n").as_bytes()).unwrap();
        let e = read_request(&mut s, &p, crate::api::gate, None).err().unwrap().unwrap();
        assert_eq!(e.status, "413 Payload Too Large");
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    fn never(_: &Paths, _: &Request) -> Response {
        panic!("a refused request reached the handler")
    }

    #[test]
    fn refused_answer_survives_the_unread_body() {
        // bughunt #10: 411 / 413 / 400 / 405 and the client still sending its body: the answer is
        // written, the write side closed and the body drained (bounded), so the client reads the
        // whole answer instead of a reset
        let big = format!("POST /index.html HTTP/1.1\r\nContent-Length: {MAX_BODY}\r\n\r\n");
        let cases: [(&str, &str); 4] = [
            ("GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", "411"),
            ("GET / HTTP/1.1\r\nContent-Length: 1, 2\r\n\r\n", "400"),
            ("GET / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n", "413"),
            (&big, "405"),
        ];
        for (head, code) in cases {
            let (mut c, mut s) = pair();
            let srv = std::thread::spawn(move || {
                let t0 = Instant::now();
                handle_conn(&mut s, &p_owned(), crate::api::gate, never);
                t0.elapsed()
            });
            c.write_all(head.as_bytes()).unwrap();
            // 48 KiB of body after the headers, then the client's side closed
            let _ = c.write_all(&vec![b'x'; 48 * 1024]);
            let _ = c.shutdown(std::net::Shutdown::Write);
            let mut got = Vec::new();
            let r = c.read_to_end(&mut got);
            let took = srv.join().unwrap();
            assert!(r.is_ok(), "{code}: {r:?}");
            let text = String::from_utf8_lossy(&got).into_owned();
            assert!(text.starts_with(&format!("HTTP/1.1 {code} ")), "{code}: {text}");
            // bounded: never more than LINGER_TIME after the answer
            assert!(took < Duration::from_secs(3), "{code}: {took:?}");
        }
        // a client that keeps sending without end: the linger stops at its byte / time bound
        let (mut c, mut s) = pair();
        c.write_all(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        let w = std::thread::spawn(move || {
            let junk = vec![b'y'; 16 * 1024];
            for _ in 0..64 {
                if c.write_all(&junk).is_err() {
                    break;
                }
            }
        });
        let t0 = Instant::now();
        handle_conn(&mut s, &p_owned(), crate::api::gate, never);
        assert!(t0.elapsed() < LINGER_TIME + Duration::from_secs(2));
        drop(s);
        let _ = w.join();
    }

    #[test]
    fn busy_answer_survives_the_unread_request() {
        // bughunt2 #8: the 503 used to be written with the request unread and the socket closed,
        // so the kernel reset it; now the write side is closed and the request drained (bounded)
        let (mut c, mut s) = pair();
        c.write_all(b"POST /cgi-bin/api HTTP/1.1\r\nContent-Length: 49152\r\n\r\n").unwrap();
        let _ = c.write_all(&vec![b'x'; 48 * 1024]);
        let srv = std::thread::spawn(move || {
            let t0 = Instant::now();
            answer_busy(&mut s);
            t0.elapsed()
        });
        let _ = c.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        let r = c.read_to_end(&mut got);
        let took = srv.join().unwrap();
        assert!(r.is_ok(), "{r:?}");
        let text = String::from_utf8_lossy(&got).into_owned();
        assert!(text.starts_with("HTTP/1.1 503 ") && text.contains("Retry-After: 1\r\n"), "{text}");
        assert!(took < LINGER_TIME + Duration::from_secs(2), "{took:?}");
        // the busy threads are capped: past MAX_BUSY the connection is closed, and every slot is
        // given back
        let busy = Arc::new(AtomicUsize::new(MAX_BUSY));
        let (_c, s) = pair();
        refuse_busy(s, &busy);
        assert_eq!(busy.load(Ordering::SeqCst), MAX_BUSY);
        let busy = Arc::new(AtomicUsize::new(0));
        let (mut c, s) = pair();
        refuse_busy(s, &busy);
        let mut got = Vec::new();
        let _ = c.shutdown(std::net::Shutdown::Write);
        c.read_to_end(&mut got).unwrap();
        assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 503 "));
        let t0 = Instant::now();
        while busy.load(Ordering::SeqCst) != 0 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(busy.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn delayed_refusal_waits_outside_the_connection_slot() {
        // bughunt2 #8: handle_conn hands a delayed answer back unwritten (the caller gives the
        // connection slot back first); answer_held counts it under HELD while it waits, then
        // writes it whole
        fn delayed(_: &Paths, _: &Request) -> Option<Response> {
            let mut r = Response::new("401 Unauthorized", "text/plain", b"no\n".to_vec());
            r.delay = Duration::from_millis(300);
            Some(r)
        }
        let (mut c, mut s) = pair();
        c.write_all(b"GET /cgi-bin/api HTTP/1.1\r\n\r\n").unwrap();
        let t0 = Instant::now();
        let held = handle_conn(&mut s, &p_owned(), delayed, never).expect("held back");
        assert!(t0.elapsed() < Duration::from_millis(250), "no wait inside the slot");
        assert_eq!(held.status, "401 Unauthorized");
        let srv = std::thread::spawn(move || answer_held(&mut s, &held));
        // while it waits it is counted as held (HELD is shared by tests: at least this one)
        std::thread::sleep(Duration::from_millis(100));
        assert!(HELD.load(Ordering::SeqCst) >= 1);
        let _ = c.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        srv.join().unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(300));
        assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 401 "));
        // an answer without a delay is written at once, nothing handed back
        let (mut c, mut s) = pair();
        c.write_all(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        let _ = c.shutdown(std::net::Shutdown::Write);
        assert!(handle_conn(&mut s, &p_owned(), crate::api::gate, never).is_none());
    }

    fn p_owned() -> Paths {
        Paths::from_env()
    }

    /// One request through handle_conn with the real gate and handler; the raw answer
    fn exchange(p: &Paths, request: &str) -> Vec<u8> {
        let (mut c, mut s) = pair();
        c.write_all(request.as_bytes()).unwrap();
        let _ = c.shutdown(std::net::Shutdown::Write);
        let p2 = p.clone();
        let srv = std::thread::spawn(move || {
            if let Some(r) = handle_conn(&mut s, &p2, crate::api::gate, crate::api::handle) {
                answer_held(&mut s, &r);
            }
        });
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        srv.join().unwrap();
        got
    }

    fn split_answer(a: &[u8]) -> (String, Vec<u8>) {
        let end = a.windows(4).position(|w| w == b"\r\n\r\n").expect("end of the headers") + 4;
        (String::from_utf8_lossy(&a[..end]).into_owned(), a[end..].to_vec())
    }

    #[test]
    fn head_on_static_files_is_get_without_the_body() {
        // r12 review: NetProxy serves its panel for GET and HEAD (httpapi/server.go:316-318) via
        // http.ServeContent (httpapi/panel.go:56): HEAD gets the GET status and headers, the same
        // Content-Length, and no body. The API keeps refusing HEAD (405, server.go:326-329), and
        // that refusal has no body either.
        let d = std::env::temp_dir().join(format!("concordd-head-static-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("run/ui/assets")).unwrap();
        std::fs::write(d.join("run/ui/index.html"), b"<!doctype html><p>panel</p>\n").unwrap();
        std::fs::write(d.join("run/ui/assets/app-1.js"), vec![b'x'; 70 * 1024]).unwrap();
        std::fs::write(d.join("token"), "t0ken\n").unwrap();
        std::fs::write(d.join("settings.ini"), "WEB_PORT=9091\n").unwrap();
        let p = Paths { dir: d.clone(), run: d.join("run"), token: d.join("token"), ..Paths::from_env() };
        for path in ["/", "/index.html", "/assets/app-1.js", "/missing.js"] {
            let (gh, gb) = split_answer(&exchange(&p, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:9091\r\n\r\n")));
            let (hh, hb) =
                split_answer(&exchange(&p, &format!("HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1:9091\r\n\r\n")));
            assert_eq!(hh, gh, "{path}: HEAD headers differ from GET");
            assert!(hb.is_empty(), "{path}: HEAD answered with a body");
            assert!(gh.contains(&format!("Content-Length: {}\r\n", gb.len())), "{path}: {gh}");
        }
        let (h, _) = split_answer(&exchange(&p, "HEAD /assets/app-1.js HTTP/1.1\r\n\r\n"));
        assert!(h.starts_with("HTTP/1.1 200 ") && h.contains("Content-Length: 71680\r\n"), "{h}");
        // another method on a static path: 405 naming both
        let (h, _) = split_answer(&exchange(&p, "DELETE /index.html HTTP/1.1\r\n\r\n"));
        assert!(h.starts_with("HTTP/1.1 405 ") && h.contains("Allow: GET, HEAD\r\n"), "{h}");
        // HEAD on the API with the token: 405 on the headers, no body
        let a = exchange(&p, "HEAD /cgi-bin/api?a=status HTTP/1.1\r\nHost: 127.0.0.1:9091\r\nX-Token: t0ken\r\n\r\n");
        let (h, b) = split_answer(&a);
        assert!(h.starts_with("HTTP/1.1 405 ") && h.contains("Allow: GET, POST\r\n"), "{h}");
        assert!(b.is_empty(), "HEAD refusal with a body: {b:?}");
        // a HEAD with a body on a static path: refused (413) on the headers, no body in the answer
        let (h, b) = split_answer(&exchange(&p, "HEAD /index.html HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"));
        assert!(h.starts_with("HTTP/1.1 413 ") && b.is_empty(), "{h}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn answer_written_whole() {
        let (mut c, mut s) = pair();
        let body = vec![b'x'; 300 * 1024];
        let w = std::thread::spawn(move || {
            write_response(&mut s, &Response::new("200 OK", "text/plain", body), false);
        });
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        w.join().unwrap();
        let text = String::from_utf8_lossy(&got[..200]).into_owned();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n") && text.contains("Content-Length: 307200\r\n"), "{text}");
        assert!(got.ends_with(&[b'x'; 16]) && got.len() > 300 * 1024);
    }
}
