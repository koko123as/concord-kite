//! Shared helpers for the integration tests (they replaced the tests/*.sh drivers): run the
//! built `concordd` against a throw-away module directory, stand-in programs for what a phone has
//! (written as small scripts into the temp dir), and an ok / FAIL tally like the old drivers had,
//! so a test reports every failed check instead of stopping at the first.
#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use regex::Regex;

pub mod apk;
pub mod doubles;
pub mod http;
pub mod yaml;

/// The repository root.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// The binary under test: $CONCORDD (CI: the static aarch64 build that ships) or the one cargo
/// built for this test run.
pub fn concordd() -> PathBuf {
    match std::env::var_os("CONCORDD") {
        Some(p) if !p.is_empty() => fs::canonicalize(p).expect("CONCORDD"),
        _ => PathBuf::from(env!("CARGO_BIN_EXE_concordd")),
    }
}

/// Whether a program is on PATH.
pub fn have(prog: &str) -> bool {
    which(prog).is_some()
}

pub fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(prog))
        .find(|p| fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false))
}

/// Required tools: a missing one fails the test (CI installs them all).
pub fn need(progs: &[&str]) {
    for p in progs {
        assert!(have(p), "{p} is needed for this test");
    }
}

/// Standard base64 with padding.
pub fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in data.chunks(3) {
        let n =
            (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                o.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

/// SHA-1 (the websocket handshake of the mock controller).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in m.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut o = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        o[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    o
}

// ------------------------------------------------------------------------------- tally

/// ok / FAIL lines like the old shell drivers (`cargo test -- --nocapture` shows them); `done`
/// panics with every failed check.
pub struct Checks {
    name: String,
    pub pass: u32,
    pub fail: u32,
    pub skip: u32,
    failures: Vec<String>,
}

impl Checks {
    pub fn new(name: &str) -> Self {
        Checks { name: name.into(), pass: 0, fail: 0, skip: 0, failures: Vec::new() }
    }
    pub fn ok(&mut self, msg: impl AsRef<str>) {
        self.pass += 1;
        println!("ok   {}", msg.as_ref());
    }
    pub fn bad(&mut self, msg: impl AsRef<str>) {
        self.fail += 1;
        println!("FAIL {}", msg.as_ref());
        self.failures.push(msg.as_ref().to_string());
    }
    pub fn skip(&mut self, msg: impl AsRef<str>) {
        self.skip += 1;
        println!("skip {}", msg.as_ref());
    }
    /// `cond && ok msg || bad "msg: detail"`
    pub fn check(&mut self, cond: bool, msg: impl AsRef<str>, detail: impl AsRef<str>) {
        if cond {
            self.ok(msg)
        } else {
            let d = detail.as_ref();
            if d.is_empty() {
                self.bad(msg)
            } else {
                self.bad(format!("{}: {}", msg.as_ref(), d))
            }
        }
    }
    /// check_has FILE PATTERN MSG (grep basic regular expression)
    pub fn has(&mut self, file: &Path, pat: &str, msg: &str) {
        if has(file, pat) {
            self.ok(msg)
        } else {
            let tail: Vec<String> = read(file).lines().rev().take(15).map(|l| format!("     | {l}")).collect();
            let tail: Vec<String> = tail.into_iter().rev().collect();
            self.bad(format!("{msg} (no '{pat}' in {})\n{}", base(file), tail.join("\n")));
        }
    }
    /// check_not FILE PATTERN MSG
    pub fn not(&mut self, file: &Path, pat: &str, msg: &str) {
        if has(file, pat) {
            self.bad(format!("{msg} ('{pat}' found in {})", base(file)))
        } else {
            self.ok(msg)
        }
    }
    pub fn done(self) {
        println!("\n{}: passed {}, failed {}, skipped {}", self.name, self.pass, self.fail, self.skip);
        if self.fail > 0 {
            panic!("{}: {} check(s) failed:\n  {}", self.name, self.fail, self.failures.join("\n  "));
        }
    }
}

fn base(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// A grep basic regular expression as a Rust regex: `\|` alternates, `( ) + ? { } |` are
/// literal, `.` `*` `[...]` `^` `$` work as in grep.
pub fn bre(pat: &str) -> Regex {
    let mut out = String::new();
    let mut it = pat.chars().peekable();
    let mut in_class = false;
    while let Some(c) = it.next() {
        if in_class {
            if c == ']' {
                in_class = false;
            }
            if c == '\\' || (c == '[' && it.peek() != Some(&':')) {
                out.push('\\');
            }
            out.push(c);
            continue;
        }
        match c {
            '\\' => match it.next() {
                Some('|') => out.push('|'),
                Some('(') => out.push('('),
                Some(')') => out.push(')'),
                Some('{') => out.push('{'),
                Some('}') => out.push('}'),
                // GNU grep BRE extensions: \? and \+ are the ERE operators
                Some('?') => out.push('?'),
                Some('+') => out.push('+'),
                Some('b') => out.push_str("\\b"),
                Some(n) => {
                    out.push('\\');
                    out.push(n)
                }
                None => out.push_str("\\\\"),
            },
            '[' => {
                in_class = true;
                out.push('[');
                if it.peek() == Some(&'^') {
                    out.push(it.next().unwrap());
                }
                if it.peek() == Some(&']') {
                    it.next();
                    out.push_str("\\]");
                }
            }
            '(' | ')' | '+' | '?' | '{' | '}' | '|' => {
                out.push('\\');
                out.push(c)
            }
            _ => out.push(c),
        }
    }
    Regex::new(&format!("(?m){out}")).unwrap_or_else(|e| panic!("pattern {pat}: {e}"))
}

/// grep -q PATTERN FILE (a missing file matches nothing)
pub fn has(file: &Path, pat: &str) -> bool {
    bre(pat).is_match(&read(file))
}

pub fn count(file: &Path, pat: &str) -> usize {
    let re = bre(pat);
    read(file).lines().filter(|l| re.is_match(l)).count()
}

// ------------------------------------------------------------------------------- files

/// A temp dir, removed (and every process started from it killed) when dropped.
pub struct Tmp(pub PathBuf);

static SEQ: AtomicU32 = AtomicU32::new(0);

impl Tmp {
    pub fn new(tag: &str) -> Tmp {
        let base = std::env::var_os("TMPDIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"));
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos();
        let p = base.join(format!("{tag}-test.{}.{n}.{ns:x}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Tmp(p.canonicalize().unwrap())
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn join(&self, p: impl AsRef<Path>) -> PathBuf {
        self.0.join(p)
    }
    /// The temp dir as text (for stand-in scripts).
    pub fn s(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = Command::new("pkill").arg("-f").arg(format!("{}/", self.0.display())).stderr(Stdio::null()).status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn read(p: impl AsRef<Path>) -> String {
    fs::read(p.as_ref()).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

pub fn write(p: impl AsRef<Path>, s: impl AsRef<[u8]>) {
    let p = p.as_ref();
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(p, s).unwrap_or_else(|e| panic!("write {}: {e}", p.display()));
}

pub fn append(p: impl AsRef<Path>, s: impl AsRef<[u8]>) {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(p.as_ref()).unwrap();
    f.write_all(s.as_ref()).unwrap();
}

/// A stand-in program (shebang script), mode 755.
pub fn write_exec(p: impl AsRef<Path>, s: &str) {
    write(p.as_ref(), s);
    chmod(p.as_ref(), 0o755);
}

pub fn chmod(p: impl AsRef<Path>, mode: u32) {
    fs::set_permissions(p.as_ref(), fs::Permissions::from_mode(mode)).unwrap();
}

pub fn mode(p: impl AsRef<Path>) -> String {
    fs::metadata(p.as_ref()).map(|m| format!("{:o}", m.permissions().mode() & 0o7777)).unwrap_or_default()
}

pub fn mkdirs(p: impl AsRef<Path>) {
    fs::create_dir_all(p.as_ref()).unwrap();
}

pub fn copy(from: impl AsRef<Path>, to: impl AsRef<Path>) {
    fs::copy(from.as_ref(), to.as_ref())
        .unwrap_or_else(|e| panic!("cp {} {}: {e}", from.as_ref().display(), to.as_ref().display()));
}

pub fn rm(p: impl AsRef<Path>) {
    let p = p.as_ref();
    if p.is_dir() && !p.is_symlink() {
        let _ = fs::remove_dir_all(p);
    } else {
        let _ = fs::remove_file(p);
    }
}

pub fn exists(p: impl AsRef<Path>) -> bool {
    p.as_ref().exists()
}

pub fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) {
    let _ = fs::remove_file(link.as_ref());
    std::os::unix::fs::symlink(target.as_ref(), link.as_ref()).unwrap();
}

/// A phone program played by the multi-call stub (common/stub.rs, binary concord-stub): a
/// symlink named like the program; the name picks what it records and answers.
pub fn stub(link: impl AsRef<Path>) {
    symlink(env!("CARGO_BIN_EXE_concord-stub"), link);
}

/// A stand-in that needs settings (the paths the old `#!/bin/sh` stubs had written into them): a
/// copy of the multi-call stub at `link` with `STUB_ROLE=role` and the settings appended to the
/// file (the stub reads them back from /proc/self/exe, see stub.rs `baked`). They travel with the
/// file when concordd copies it (the profile worker's private bin/curl) and work where the
/// caller clears the environment; the stub does not pass them on to what it runs.
pub fn stub_with(link: impl AsRef<Path>, role: &str, settings: &[(&str, &str)]) {
    let mut b = fs::read(env!("CARGO_BIN_EXE_concord-stub")).expect("concord-stub");
    let mut conf = format!("STUB_ROLE={role}\n");
    for (k, v) in settings {
        assert!(!v.contains('\n'), "stub setting {k} has a newline");
        conf.push_str(&format!("{k}={v}\n"));
    }
    b.extend_from_slice(conf.as_bytes());
    b.extend_from_slice(b"CSTUBENV");
    b.extend_from_slice(&(conf.len() as u64).to_le_bytes());
    let link = link.as_ref();
    rm(link);
    write(link, b);
    chmod(link, 0o755);
}

/// touch -d: set a file's mtime (seconds since the epoch).
pub fn set_mtime(p: impl AsRef<Path>, secs: i64) {
    let f = fs::OpenOptions::new().write(true).open(p.as_ref()).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_secs(secs as u64)).unwrap();
}

pub fn mtime(p: impl AsRef<Path>) -> i64 {
    fs::metadata(p.as_ref())
        .and_then(|m| m.modified())
        .map(|t| t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64)
        .unwrap_or(0)
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

pub fn msecs() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()
}

/// The old drivers' set_ini: replace KEY=... (the value as written) or append the line.
pub fn set_ini(file: &Path, key: &str, val: &str) {
    let t = read(file);
    let pre = format!("{key}=");
    let mut found = false;
    let mut out = String::new();
    for l in t.lines() {
        if l.starts_with(&pre) {
            found = true;
            out.push_str(&format!("{key}={val}\n"));
        } else {
            out.push_str(l);
            out.push('\n');
        }
    }
    if !found {
        out.push_str(&format!("{key}={val}\n"));
    }
    write(file, out);
}

/// The lines of a file that start with KEY= replaced (sed -i "s/^KEY=.*/KEY=VAL/"), nothing
/// appended.
pub fn sed_key(file: &Path, key: &str, val: &str) {
    let t = read(file);
    let pre = format!("{key}=");
    let out: String =
        t.lines().map(|l| if l.starts_with(&pre) { format!("{key}={val}\n") } else { format!("{l}\n") }).collect();
    write(file, out);
}

// ------------------------------------------------------------------------------- processes

pub struct Out {
    pub rc: i32,
    pub out: String,
    pub err: String,
}

impl Out {
    pub fn both(&self) -> String {
        format!("{}{}", self.out, self.err)
    }
}

/// Run to the end; stdin empty unless the command sets one. A signal death is 128 + signal.
pub fn run(cmd: &mut Command) -> Out {
    use std::os::unix::process::ExitStatusExt;
    cmd.stdin(Stdio::null());
    let o = cmd.output().unwrap_or_else(|e| panic!("run {cmd:?}: {e}"));
    let rc = o.status.code().unwrap_or_else(|| 128 + o.status.signal().unwrap_or(0));
    Out {
        rc,
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Run with stdin from a file.
pub fn run_in(cmd: &mut Command, input: &Path) -> Out {
    cmd.stdin(fs::File::open(input).unwrap());
    use std::os::unix::process::ExitStatusExt;
    let o = cmd.output().unwrap();
    let rc = o.status.code().unwrap_or_else(|| 128 + o.status.signal().unwrap_or(0));
    Out {
        rc,
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// `sh -c SCRIPT` (for the odd pipeline a test needs), its stdout.
pub fn sh(script: &str) -> String {
    run(Command::new("sh").arg("-c").arg(script)).out
}

/// A background process, killed (and reaped) when dropped.
pub struct Bg(pub std::process::Child);

impl Bg {
    pub fn spawn(cmd: &mut Command) -> Bg {
        Bg(cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap())
    }
    pub fn pid(&self) -> u32 {
        self.0.id()
    }
    pub fn alive(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
    pub fn wait(&mut self) -> i32 {
        self.0.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1)
    }
}

impl Drop for Bg {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn kill(pid: impl ToString, sig: &str) {
    let _ = Command::new("kill").arg(format!("-{sig}")).arg(pid.to_string()).stderr(Stdio::null()).status();
}

pub fn proc_alive(pid: &str) -> bool {
    !pid.is_empty() && Path::new(&format!("/proc/{pid}")).is_dir()
}

/// pgrep -f PATTERN finds something
pub fn pgrep(pat: &str) -> bool {
    Command::new("pgrep").arg("-f").arg(pat).stdout(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

pub fn sleep(secs: f64) {
    std::thread::sleep(Duration::from_secs_f64(secs));
}

/// Wait up to `tenths` tenths of a second for FILE to match the grep pattern.
pub fn wait_for(file: &Path, tenths: u32, pat: &str) -> bool {
    let re = bre(pat);
    for _ in 0..tenths {
        if re.is_match(&read(file)) {
            return true;
        }
        sleep(0.1);
    }
    false
}

pub fn wait_until(tenths: u32, mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..tenths {
        if f() {
            return true;
        }
        sleep(0.1);
    }
    f()
}

/// A free TCP port on 127.0.0.1 (several tests run at once, so no fixed ports).
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// `count` free consecutive-ish ports (each one checked free for TCP and UDP).
pub fn free_ports(count: usize) -> Vec<u16> {
    let mut v = Vec::new();
    while v.len() < count {
        let p = free_port();
        if !v.contains(&p) && std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok() {
            v.push(p);
        }
    }
    v
}

/// Wait until something answers HTTP on the port (curl -s -o /dev/null URL).
pub fn wait_http(url: &str, tenths: u32) -> bool {
    wait_until(tenths, || {
        Command::new("curl")
            .args(["-s", "-o", "/dev/null", url])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

/// sha256 hex of bytes (sha256sum)
pub fn sha256_hex(data: &[u8]) -> String {
    let mut c = Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(data).unwrap();
    let o = c.wait_with_output().unwrap();
    String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or("").to_string()
}

pub fn elapsed_ms(t: Instant) -> u128 {
    t.elapsed().as_millis()
}

/// Rewrite the golden file when UPDATE_GOLDEN=1, then compare; a difference is shown as a diff.
pub fn golden(c: &mut Checks, gold: &Path, got: &str, okmsg: &str, badmsg: &str) {
    if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
        write(gold, got);
        c.ok(format!("{okmsg} (golden written)"));
        return;
    }
    let want = read(gold);
    if want == got {
        c.ok(okmsg);
    } else {
        let t = Tmp::new("golden-diff");
        write(t.join("got"), got);
        let d = run(Command::new("diff").arg("-u").arg(gold).arg(t.join("got")));
        let d: String = d.out.lines().take(80).map(|l| format!("     | {l}\n")).collect();
        c.bad(format!("{badmsg}\n{d}"));
    }
}

/// A minimal aarch64 ELF64 file standing in for a core: `dynamic` adds a PT_INTERP program header
/// (upstream's release assets), `ebpf` the name only the eBPF data plane carries (the module's
/// static core); concordd's corebin reads just these.
pub fn fake_core_elf(dynamic: bool, ebpf: bool) -> Vec<u8> {
    let mut b = vec![0u8; 64 + 56];
    b[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&183u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[64..68].copy_from_slice(&(if dynamic { 3u32 } else { 1u32 }).to_le_bytes());
    if ebpf {
        b.extend_from_slice(b"kited_lo_ingress");
    }
    b
}
