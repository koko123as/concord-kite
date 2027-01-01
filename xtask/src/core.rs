//! `cargo xtask build-core [--prepare]`: the concord core the module ships, built from source.
//!
//! 1. tools/core.lock names the upstream repository and commit (`repo=`, `commit=`, `version=`).
//! 2. The source: a shallow fetch of exactly that commit into $CORE_SRC_DIR (default
//!    target/core-src; reused when it already is that commit with these patches applied), the
//!    module's eBPF crates copied in as kite/core-ebpf when native/core-ebpf exists (without its
//!    ebpf-progs/, target/, Cargo.lock), then every native/core-patches/*.patch in name order with
//!    `git apply`. A patch that does not apply stops the build with the patch's name, the commit
//!    and git's reason.
//! 3. `--prepare` stops here (CI runs it first; it is also how a new commit is tried).
//! 4. `cargo build --release --locked -p concord-desktop --bin concord --target $TARGET`
//!    (default aarch64-unknown-linux-musl, static; `--features $CORE_FEATURES` when set) with the
//!    toolchain the upstream rust-toolchain.toml names, no Go (GO points nowhere, so the optional
//!    Tailscale library is not built; a static core could not load it anyway). C/C++ compilers
//!    for $TARGET come from the environment (CC_<target>, CXX_<target>, AR_<target>,
//!    CARGO_TARGET_<TARGET>_LINKER), as in upstream's release workflow.
//! 5. The binary must be static (no PT_INTERP) and carry the CA bundle (at least MIN_CA_CERTS
//!    PEM certificates); it goes to $OUT (default files/bin) as `concord`.
//!    files/bin/concord.tag must name core.lock's version.
//!
//! The CA bundle: upstream embeds assets/ca-certificates.crt (crates/engine/src/trust.rs) as its
//! trust store next to the system's, and its checkout holds an empty placeholder that upstream's
//! release workflow fills (.github/actions/ca-bundle). core.lock pins the same file (`ca-bundle=`,
//! `ca-bundle-sha256=`); it is downloaded once into target/core-ca (curl), checked and copied into
//! the source after step 2. A musl core finds no system store on Android (rustls-native-certs
//! looks in /etc/ssl; the phone's store is /system/etc/security/cacerts, which concordd hands the
//! core as SSL_CERT_DIR), so without the bundle it trusts nothing: r9-fix1, every TLS handshake
//! (DoH, HTTPS through the nodes) failed with UnknownIssuer.
//!
//! Other environment: CARGO_TARGET_DIR (default $CORE_SRC_DIR/target), CORE_JOBS (cargo -j).
use crate::{cmd, die, repo, run, sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub struct Lock {
    pub repo: String,
    pub commit: String,
    pub version: String,
    /// the CA bundle the core embeds: (url, sha256); build-core refuses to build without it
    pub ca_bundle: Option<(String, String)>,
}

/// A core with fewer PEM certificates than this embedded has no usable CA bundle (curl's bundle
/// holds about 120 roots; the empty placeholder none).
pub const MIN_CA_CERTS: usize = 100;
const PEM_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";

/// How many PEM certificates `b` holds (a bundle, or a binary that embeds one).
pub fn pem_cert_count(b: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while let Some(off) = b[i..].iter().position(|&c| c == b'-') {
        let at = i + off;
        if b[at..].starts_with(PEM_BEGIN) {
            n += 1;
            i = at + PEM_BEGIN.len();
        } else {
            i = at + 1;
        }
    }
    n
}

/// tools/core.lock: `key=value` lines, `#` comments.
pub fn parse_lock(text: &str) -> Result<Lock, String> {
    let get = |k: &str| {
        text.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .find_map(|l| l.split_once('=').filter(|(a, _)| a.trim() == k).map(|(_, v)| v.trim().to_string()))
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("tools/core.lock: no {k}="))
    };
    let ca_bundle = match (get("ca-bundle").ok(), get("ca-bundle-sha256").ok()) {
        (Some(u), Some(h)) => {
            if !u.starts_with("https://") {
                return Err(format!("tools/core.lock: ca-bundle must be an https:// URL, not {u}"));
            }
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("tools/core.lock: ca-bundle-sha256 must be 64 hex digits, not {h}"));
            }
            Some((u, h.to_ascii_lowercase()))
        }
        (None, None) => None,
        _ => return Err("tools/core.lock: ca-bundle= and ca-bundle-sha256= go together".to_string()),
    };
    let lock = Lock { repo: get("repo")?, commit: get("commit")?, version: get("version")?, ca_bundle };
    if lock.commit.len() != 40 || !lock.commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("tools/core.lock: commit must be a full 40-digit SHA, not {}", lock.commit));
    }
    Ok(lock)
}

/// What goes into kite/core-ebpf: the workspace without its eBPF programs (ebpf-progs/), build
/// output and lockfile.
fn crate_files(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, rel: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(root.join(rel)) else { return };
        let mut es: Vec<_> = rd.flatten().collect();
        es.sort_by_key(|e| e.file_name());
        for e in es {
            let name = e.file_name();
            let r = rel.join(&name);
            if rel.as_os_str().is_empty()
                && matches!(name.to_str(), Some("target" | "ebpf-progs" | "Cargo.lock" | ".gitignore" | "dist"))
            {
                continue;
            }
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                walk(root, &r, out);
            } else {
                out.push(r);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, Path::new(""), &mut out);
    out
}

/// The patches, in the order they are applied.
pub fn patches(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "patch"))
        .collect();
    v.sort();
    v
}

/// One hash over the commit, the patches and the crate: the prepared source is reused while it
/// does not change.
fn fingerprint(lock: &Lock, patches: &[PathBuf], crate_dir: &Path) -> String {
    let mut h = sha256::Sha256::default();
    h.update(lock.commit.as_bytes());
    for p in patches {
        h.update(p.file_name().unwrap_or_default().to_string_lossy().as_bytes());
        h.update(&fs::read(p).unwrap_or_default());
    }
    for f in crate_files(crate_dir) {
        h.update(f.to_string_lossy().as_bytes());
        h.update(&fs::read(crate_dir.join(&f)).unwrap_or_default());
    }
    h.hex()
}

fn git_out(dir: &Path, args: &[&str]) -> Option<String> {
    let o = cmd("git").arg("-C").arg(dir).args(args).stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// The upstream commit with the crate and the patches, in `src`.
fn prepare(lock: &Lock, src: &Path) {
    let root = repo();
    let crate_dir = root.join("native/core-ebpf");
    let pdir = root.join("native/core-patches");
    let ps = patches(&pdir);
    let fp = fingerprint(lock, &ps, &crate_dir);
    let stamp = src.join(".kite-prepared");
    if git_out(src, &["rev-parse", "HEAD"]).as_deref() == Some(lock.commit.as_str())
        && fs::read_to_string(&stamp).ok().as_deref() == Some(fp.as_str())
    {
        println!("core source {} is up to date (concord {} + {} patches)", src.display(), &lock.commit[..12], ps.len());
        return;
    }
    if git_out(src, &["cat-file", "-e", &format!("{}^{{commit}}", lock.commit)]).is_some() {
        // the commit is already here: back to it, untouched (the build output in target/ stays)
        run(cmd("git").arg("-C").arg(src).args(["checkout", "-q", "--force", "--detach", &lock.commit]));
        run(cmd("git").arg("-C").arg(src).args(["clean", "-qfdx", "-e", "/target"]));
    } else {
        let _ = fs::remove_dir_all(src);
        fs::create_dir_all(src).unwrap_or_else(|e| die(format!("{}: {e}", src.display())));
        run(cmd("git").arg("-C").arg(src).args(["init", "-q"]));
        println!("fetching {} {}", lock.repo, lock.commit);
        run(cmd("git").arg("-C").arg(src).args(["fetch", "-q", "--depth", "1", &lock.repo, &lock.commit]));
        run(cmd("git").arg("-C").arg(src).args(["checkout", "-q", "--detach", "FETCH_HEAD"]));
    }
    let head = git_out(src, &["rev-parse", "HEAD"]).unwrap_or_default();
    if head != lock.commit {
        die(format!("core source: HEAD is {head}, tools/core.lock wants {}", lock.commit));
    }
    let dst = src.join("kite/core-ebpf");
    for f in crate_files(&crate_dir).into_iter().filter(|_| crate_dir.is_dir()) {
        let to = dst.join(&f);
        if let Some(d) = to.parent() {
            let _ = fs::create_dir_all(d);
        }
        fs::copy(crate_dir.join(&f), &to).unwrap_or_else(|e| die(format!("{}: {e}", to.display())));
    }
    for p in &ps {
        let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let o = cmd("git")
            .arg("-C")
            .arg(src)
            .args(["apply", "--whitespace=nowarn"])
            .arg(p)
            .output()
            .unwrap_or_else(|e| die(format!("cannot run git apply: {e}")));
        if !o.status.success() {
            die(format!(
                "native/core-patches/{name} does not apply to {} {}:\n{}\n\
                 (tools/core.lock was changed or the patch is stale: rebase it on that commit and \
                 regenerate it, see native/core-patches/README.md)",
                lock.repo,
                lock.commit,
                String::from_utf8_lossy(&o.stderr).trim_end()
            ));
        }
        println!("applied {name}");
    }
    let _ = fs::write(&stamp, &fp);
}

/// The pinned CA bundle into `src`/assets/ca-certificates.crt (where upstream's release workflow
/// puts it), downloaded once into target/core-ca and checked against its sha256.
fn install_ca_bundle(lock: &Lock, src: &Path) {
    let Some((url, want)) = &lock.ca_bundle else {
        die("tools/core.lock: no ca-bundle= / ca-bundle-sha256=: the core would embed an empty CA bundle and \
             trust nothing on Android")
    };
    let cache = repo().join("target/core-ca");
    let _ = fs::create_dir_all(&cache);
    let name = url.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("ca-bundle.pem");
    let file = cache.join(name);
    let ok = |p: &Path| sha256::file_hex(p).ok().as_deref() == Some(want.as_str());
    if !ok(&file) {
        println!("fetching the CA bundle {url}");
        let part = cache.join(format!(".{name}.part"));
        run(cmd("curl").args(["-fsSL", "--retry", "3", "-o"]).arg(&part).arg(url));
        if !ok(&part) {
            let got = sha256::file_hex(&part).unwrap_or_default();
            let _ = fs::remove_file(&part);
            die(format!("CA bundle {url}: sha256 {got}, tools/core.lock wants {want}"));
        }
        fs::rename(&part, &file).unwrap_or_else(|e| die(format!("{}: {e}", file.display())));
    }
    let bytes = fs::read(&file).unwrap_or_else(|e| die(format!("{}: {e}", file.display())));
    let n = pem_cert_count(&bytes);
    if n < MIN_CA_CERTS {
        die(format!("CA bundle {url}: {n} certificates, fewer than {MIN_CA_CERTS}"));
    }
    let dst = src.join("assets/ca-certificates.crt");
    if fs::read(&dst).ok().as_deref() != Some(bytes.as_slice()) {
        if let Some(d) = dst.parent() {
            let _ = fs::create_dir_all(d);
        }
        fs::write(&dst, &bytes).unwrap_or_else(|e| die(format!("{}: {e}", dst.display())));
    }
    println!("CA bundle {name}: {n} certificates -> assets/ca-certificates.crt");
}

/// `channel = "1.100.0"` of a rust-toolchain.toml
pub fn toolchain_channel(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == "channel").then(|| v.trim().trim_matches('"').to_string()).filter(|v| !v.is_empty())
    })
}

/// Whether an ELF file asks for a program interpreter (dynamically linked).
pub fn has_interp(b: &[u8]) -> Option<bool> {
    if b.len() < 64 || &b[..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        return None; // ELF64 little endian only
    }
    let u16_at = |o: usize| b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let u64_at = |o: usize| b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])));
    let phoff = u64_at(32)? as usize;
    let (phentsize, phnum) = (u16_at(54)? as usize, u16_at(56)? as usize);
    for i in 0..phnum {
        let o = phoff + i * phentsize;
        let t = b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))?;
        if t == 3 {
            return Some(true);
        }
    }
    Some(false)
}

pub fn build(args: &[String]) {
    let prepare_only = match args {
        [] => false,
        [a] if a == "--prepare" => true,
        _ => {
            die("usage: cargo xtask build-core [--prepare]   (CORE_SRC_DIR, TARGET, OUT, CORE_JOBS, CARGO_TARGET_DIR)")
        }
    };
    let root = repo();
    let text =
        fs::read_to_string(root.join("tools/core.lock")).unwrap_or_else(|e| die(format!("tools/core.lock: {e}")));
    let lock = parse_lock(&text).unwrap_or_else(|e| die(e));
    let tag = fs::read_to_string(root.join("files/bin/concord.tag")).unwrap_or_default();
    if tag.trim() != lock.version {
        die(format!("files/bin/concord.tag says {:?}, tools/core.lock version is {}", tag.trim(), lock.version));
    }
    let env = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty());
    let src = env("CORE_SRC_DIR").map(|d| root.join(d)).unwrap_or_else(|| root.join("target/core-src"));
    prepare(&lock, &src);
    install_ca_bundle(&lock, &src);
    if prepare_only {
        return;
    }
    let target = env("TARGET").unwrap_or_else(|| "aarch64-unknown-linux-musl".into());
    let mut c = cmd("cargo");
    c.args(["build", "--release", "--locked", "-p", "concord-desktop", "--bin", "concord"])
        .args(["--target", &target])
        .current_dir(&src)
        .env("CORE_EBPF_SETTINGS_DEF", root.join("files/scripts/settings.def"))
        // no Go: concord-tsnet's build script then skips the Tailscale library (a warning)
        .env("GO", "/nonexistent/no-go-toolchain")
        .env_remove("CONCORD_DIST_RELEASE")
        .env_remove("CONCORD_TSNET_REQUIRED");
    // the upstream toolchain by name: its rust-toolchain.toml also lists a dozen targets rustup
    // would otherwise fetch; only $TARGET is needed (CI installs it)
    if let Some(ch) = toolchain_channel(&fs::read_to_string(src.join("rust-toolchain.toml")).unwrap_or_default()) {
        c.env("RUSTUP_TOOLCHAIN", ch);
    }
    if let Some(f) = env("CORE_FEATURES") {
        c.args(["--features", &f]);
    }
    if let Some(j) = env("CORE_JOBS") {
        c.args(["-j", &j]);
    }
    run(&mut c);
    let out_dir = env("CARGO_TARGET_DIR").map(|d| src.join(d)).unwrap_or_else(|| src.join("target"));
    let bin = out_dir.join(&target).join("release/concord");
    let bytes = fs::read(&bin).unwrap_or_else(|e| die(format!("{}: {e}", bin.display())));
    match has_interp(&bytes) {
        Some(false) => {}
        Some(true) => {
            die(format!("{} is dynamically linked (PT_INTERP); the module needs a static core", bin.display()))
        }
        None => die(format!("{}: not an ELF64 little-endian file", bin.display())),
    }
    let ca = pem_cert_count(&bytes);
    if ca < MIN_CA_CERTS {
        die(format!(
            "{} embeds {ca} CA certificates (fewer than {MIN_CA_CERTS}): it would trust nothing on Android",
            bin.display()
        ));
    }
    let out = env("OUT").map(PathBuf::from).unwrap_or_else(|| root.join("files/bin"));
    let _ = fs::create_dir_all(&out);
    let dst = out.join("concord");
    let tmp = out.join(".concord.tmp");
    fs::write(&tmp, &bytes).unwrap_or_else(|e| die(format!("{}: {e}", tmp.display())));
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    fs::rename(&tmp, &dst).unwrap_or_else(|e| die(format!("{}: {e}", dst.display())));
    println!(
        "{} {} bytes (concord {} + {} patches, static {target}, {ca} CA certificates)",
        dst.display(),
        bytes.len(),
        lock.version,
        patches(&root.join("native/core-patches")).len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_lines() {
        let l =
            parse_lock("# c\nrepo=https://x/y.git\ncommit=7305c410cbba7d09e75aef7f9e74c8cf85f375c3\nversion = v1\n")
                .unwrap();
        assert_eq!((l.repo.as_str(), l.version.as_str()), ("https://x/y.git", "v1"));
        assert!(parse_lock("repo=a\ncommit=abc\nversion=v\n").is_err());
        assert!(parse_lock("repo=a\nversion=v\n").is_err());
        assert!(parse_lock("#commit=7305c410cbba7d09e75aef7f9e74c8cf85f375c3\nrepo=a\nversion=v\n").is_err());
    }

    #[test]
    fn the_repository_lock_parses_and_the_patches_exist() {
        let root = repo();
        let l = parse_lock(&fs::read_to_string(root.join("tools/core.lock")).unwrap()).unwrap();
        assert!(l.repo.ends_with("concord-net/concord.git"));
        assert_eq!(fs::read_to_string(root.join("files/bin/concord.tag")).unwrap().trim(), l.version);
        for p in patches(&root.join("native/core-patches")) {
            assert!(fs::read_to_string(&p).unwrap().contains("diff --git"), "{}", p.display());
        }
        let files = crate_files(&root.join("native/core-ebpf"));
        // the crates the core links (ext and what it depends on); no root package since r30
        for f in ["Cargo.toml", "ext/src/lib.rs", "tc/src/lib.rs", "runtime-core/Cargo.toml"] {
            assert!(files.iter().any(|x| x == Path::new(f)), "{f}");
        }
        assert!(!files.iter().any(|f| f.starts_with("ebpf-progs") || f.starts_with("target")));
    }

    #[test]
    fn lock_ca_bundle() {
        let base = "repo=https://x/y.git\ncommit=7305c410cbba7d09e75aef7f9e74c8cf85f375c3\nversion=v1\n";
        assert!(parse_lock(base).unwrap().ca_bundle.is_none());
        let h = "A41b5d356aea97a529fe27e0f7316d2f9d946d75927476cf9cf1b90637d00505";
        let l = parse_lock(&format!("{base}ca-bundle=https://curl.se/ca/c.pem\nca-bundle-sha256={h}\n")).unwrap();
        assert_eq!(l.ca_bundle, Some(("https://curl.se/ca/c.pem".to_string(), h.to_ascii_lowercase())));
        assert!(parse_lock(&format!("{base}ca-bundle=https://curl.se/ca/c.pem\n")).is_err());
        assert!(parse_lock(&format!("{base}ca-bundle-sha256={h}\n")).is_err());
        assert!(parse_lock(&format!("{base}ca-bundle=http://curl.se/c.pem\nca-bundle-sha256={h}\n")).is_err());
        assert!(parse_lock(&format!("{base}ca-bundle=https://curl.se/c.pem\nca-bundle-sha256=abc\n")).is_err());
    }

    #[test]
    fn the_repository_lock_pins_a_ca_bundle() {
        let l = parse_lock(&fs::read_to_string(repo().join("tools/core.lock")).unwrap()).unwrap();
        let (url, sha) = l.ca_bundle.expect("tools/core.lock must pin the CA bundle the core embeds");
        assert!(url.starts_with("https://curl.se/ca/cacert-") && url.ends_with(".pem"), "{url}");
        assert_eq!(sha.len(), 64);
    }

    #[test]
    fn pem_certificates_are_counted() {
        assert_eq!(pem_cert_count(b""), 0);
        assert_eq!(pem_cert_count(b"----- -----BEGIN CERT"), 0);
        let one = "Title\n=====\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_cert_count(one.as_bytes()), 1);
        let mut bin = vec![0u8, 0x2d, 0x2d, 7];
        for _ in 0..3 {
            bin.extend_from_slice(one.as_bytes());
            bin.push(0);
        }
        assert_eq!(pem_cert_count(&bin), 3);
        assert!(pem_cert_count(&bin) < MIN_CA_CERTS);
    }

    #[test]
    fn toolchain_file() {
        assert_eq!(
            toolchain_channel("[toolchain]\nchannel = \"1.100.0\"\ncomponents = [\"clippy\"]\n").as_deref(),
            Some("1.100.0")
        );
        assert_eq!(toolchain_channel("[toolchain]\n"), None);
    }

    #[test]
    fn elf_interp() {
        let mut b = vec![0u8; 64 + 56 * 2];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&2u16.to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        assert_eq!(has_interp(&b), Some(false));
        b[120..124].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        assert_eq!(has_interp(&b), Some(true));
        assert_eq!(has_interp(b"#!/bin/sh"), None);
    }
}
