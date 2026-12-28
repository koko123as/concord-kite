//! `cargo xtask fetch-bins` (was tools/fetch-bins.sh): downloads the pinned third-party binaries
//! (tools/bins.lock) into files/bin (or $OUT) and verifies them. A file already there with the
//! right sha256 is kept. Exits 1 on any mismatch, and nothing half-done is left in the output
//! directory. Needs curl, and tar with xz for .tar.xz downloads (as before).
//!
//! bins.lock: one line each, NAME|URL|SHA256 of the download|member (raw = the download
//! itself)|SHA256 of the installed file; `#` lines and blank lines are skipped.
use crate::{cmd, die, repo, run, sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub struct Pin {
    pub name: String,
    pub url: String,
    pub dl_sha: String,
    pub member: String,
    pub file_sha: String,
}

/// The lines of bins.lock (fields as `IFS='|' read -r name url dsha member fsha` split them: the
/// last field keeps any further `|`).
pub fn parse(text: &str) -> Vec<Pin> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let mut f = l.splitn(5, '|').map(|s| s.trim_matches([' ', '\t']).to_string());
            let mut next = || f.next().unwrap_or_default();
            Pin { name: next(), url: next(), dl_sha: next(), member: next(), file_sha: next() }
        })
        .collect()
}

fn sha(p: &Path) -> String {
    sha256::file_hex(p).unwrap_or_default()
}

/// A scratch directory (mktemp -d), removed when dropped (trap ... EXIT).
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    for e in fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        let t = e.file_type().ok()?;
        if t.is_file() && e.file_name().to_str() == Some(name) {
            return Some(p);
        }
        if t.is_dir() {
            if let Some(f) = find_file(&p, name) {
                return Some(f);
            }
        }
    }
    None
}

pub fn fetch(args: &[String]) {
    if !args.is_empty() {
        die("usage: cargo xtask fetch-bins   (OUT=dir to put the binaries elsewhere than files/bin)");
    }
    let repo = repo();
    // OUT is relative to the repository root, as it was for the script (it cd'd there first)
    let out = repo.join(std::env::var("OUT").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "files/bin".into()));
    let lock =
        fs::read_to_string(repo.join("tools/bins.lock")).unwrap_or_else(|e| die(format!("tools/bins.lock: {e}")));
    fs::create_dir_all(&out).unwrap_or_else(|e| die(format!("mkdir {}: {e}", out.display())));
    let w = Scratch(std::env::temp_dir().join(format!("xtask-fetch-bins.{}", std::process::id())));
    let _ = fs::remove_dir_all(&w.0);
    fs::create_dir_all(&w.0).unwrap_or_else(|e| die(format!("mkdir {}: {e}", w.0.display())));
    for p in parse(&lock) {
        let dst = out.join(&p.name);
        if dst.is_file() && sha(&dst) == p.file_sha {
            println!("ok   {} (already there)", p.name);
            continue;
        }
        println!("get  {} <- {}", p.name, p.url);
        let dl = w.0.join("dl");
        run(cmd("curl").args(["-fsSL", "--retry", "3", "-o"]).arg(&dl).arg(&p.url));
        let got = sha(&dl);
        if got != p.dl_sha {
            die(format!("FAIL {}: download sha256 {got}, want {}", p.name, p.dl_sha));
        }
        let bin = w.0.join(format!("{}.bin", p.name));
        if p.member == "raw" {
            fs::copy(&dl, &bin).unwrap_or_else(|e| die(format!("copy: {e}")));
        } else {
            let x = w.0.join("x");
            fs::create_dir_all(&x).unwrap_or_else(|e| die(format!("mkdir: {e}")));
            run(cmd("tar").arg("-xf").arg(&dl).arg("-C").arg(&x));
            let f = find_file(&x, &p.member)
                .unwrap_or_else(|| die(format!("FAIL {}: no {} in the archive", p.name, p.member)));
            fs::copy(&f, &bin).unwrap_or_else(|e| die(format!("copy: {e}")));
            let _ = fs::remove_dir_all(&x);
        }
        let got = sha(&bin);
        if got != p.file_sha {
            die(format!("FAIL {}: file sha256 {got}, want {}", p.name, p.file_sha));
        }
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| die(format!("chmod: {e}")));
        // mv -f: the scratch directory may be on another file system, so copy next to the target
        // and rename there (the target never holds a partial file)
        let part = out.join(format!(".{}.part", p.name));
        fs::copy(&bin, &part).unwrap_or_else(|e| die(format!("copy to {}: {e}", out.display())));
        fs::rename(&part, &dst).unwrap_or_else(|e| {
            let _ = fs::remove_file(&part);
            die(format!("mv {}: {e}", dst.display()))
        });
        println!("ok   {} {}", p.name, p.file_sha);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_lock_file() {
        let pins = parse(&fs::read_to_string(repo().join("tools/bins.lock")).unwrap());
        let names: Vec<&str> = pins.iter().map(|p| p.name.as_str()).collect();
        // (the concord core is built from source: tools/core.lock, cargo xtask build-core)
        assert_eq!(names, ["qjs", "curl"]);
        for p in &pins {
            assert!(p.url.starts_with("https://"), "{}", p.url);
            assert_eq!(p.dl_sha.len(), 64);
            assert_eq!(p.file_sha.len(), 64);
        }
        assert_eq!(pins[1].member, "curl");
        assert_eq!(pins[0].member, "raw");
    }

    #[test]
    fn skips_comments_and_blank_lines() {
        let p = parse("# x|y\n\n  \na|https://e/a|1|raw|2\n");
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].name.as_str(), p[0].file_sha.as_str()), ("a", "2"));
    }
}
