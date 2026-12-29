//! `cargo xtask build-core [--prepare]`: the concord core the module ships, built from source.
//!
//! 1. tools/core.lock names the upstream repository and commit (`repo=`, `commit=`, `version=`).
//! 2. The source: a shallow fetch of exactly that commit into $CORE_SRC_DIR (default
//!    target/core-src; reused when it already is that commit with these patches applied), the
//!    module's eBPF crate copied in as kite/core-ebpf when native/core-ebpf exists (without its
//!    ebpf/, target/, Cargo.lock), then every native/core-patches/*.patch in name order with
//!    `git apply`. A patch that does not apply stops the build with the patch's name, the commit
//!    and git's reason.
//! 3. `--prepare` stops here (CI runs it first; it is also how a new commit is tried).
//! 4. `cargo build --release --locked -p concord-desktop --bin concord --target $TARGET`
//!    (default aarch64-unknown-linux-musl, static; `--features $CORE_FEATURES` when set) with the
//!    toolchain the upstream rust-toolchain.toml names, no Go (GO points nowhere, so the optional
//!    Tailscale library is not built; a static core could not load it anyway). C/C++ compilers
//!    for $TARGET come from the environment (CC_<target>, CXX_<target>, AR_<target>,
//!    CARGO_TARGET_<TARGET>_LINKER), as in upstream's release workflow.
//! 5. The binary must be static (no PT_INTERP); it goes to $OUT (default files/bin) as `concord`.
//!    files/bin/concord.tag must name core.lock's version.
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
    let lock = Lock { repo: get("repo")?, commit: get("commit")?, version: get("version")? };
    if lock.commit.len() != 40 || !lock.commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("tools/core.lock: commit must be a full 40-digit SHA, not {}", lock.commit));
    }
    Ok(lock)
}

/// What goes into kite/core-ebpf: the crate without its eBPF program, build output and lockfile.
fn crate_files(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, rel: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(root.join(rel)) else { return };
        let mut es: Vec<_> = rd.flatten().collect();
        es.sort_by_key(|e| e.file_name());
        for e in es {
            let name = e.file_name();
            let r = rel.join(&name);
            if rel.as_os_str().is_empty()
                && matches!(name.to_str(), Some("target" | "ebpf" | "Cargo.lock" | ".gitignore" | "dist"))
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
    let out = env("OUT").map(PathBuf::from).unwrap_or_else(|| root.join("files/bin"));
    let _ = fs::create_dir_all(&out);
    let dst = out.join("concord");
    let tmp = out.join(".concord.tmp");
    fs::write(&tmp, &bytes).unwrap_or_else(|e| die(format!("{}: {e}", tmp.display())));
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    fs::rename(&tmp, &dst).unwrap_or_else(|e| die(format!("{}: {e}", dst.display())));
    println!(
        "{} {} bytes (concord {} + {} patches, static {target})",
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
        assert!(files.iter().any(|f| f == Path::new("src/lib.rs")));
        assert!(!files.iter().any(|f| f.starts_with("ebpf") || f.starts_with("target")));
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
