//! `cargo xtask build-panel [--no-install]` (was tools/build-panel.sh): builds the web panel from
//! source (panel/, Preact + Vite + TypeScript, versions pinned in panel/package-lock.json) into
//! files/run/ui, which the module ships and concordd serves. files/run/ui is build output and not
//! committed. npm / vite stay the panel's toolchain; only the orchestration moved here.
use crate::{cmd, die, repo, run};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn build(args: &[String]) {
    let install = match args {
        [] => true,
        [a] if a == "--no-install" => false,
        _ => die("usage: cargo xtask build-panel [--no-install]"),
    };
    let repo = repo();
    let panel = repo.join("panel");
    if install {
        run(cmd("npm").args(["ci", "--no-audit", "--no-fund"]).current_dir(&panel));
    }
    run(cmd("npm").args(["run", "build"]).current_dir(&panel));
    if !panel.join("dist/index.html").is_file() {
        die("panel build produced no index.html");
    }
    let ui = repo.join("files/run/ui");
    if ui.exists() {
        fs::remove_dir_all(&ui).unwrap_or_else(|e| die(format!("cannot remove files/run/ui: {e}")));
    }
    copy_tree(&panel.join("dist"), &ui);
    let (files, kb) = usage(&ui);
    println!("panel: {files} files, {kb} KB in files/run/ui");
}

/// cp -R
fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap_or_else(|e| die(format!("mkdir {}: {e}", to.display())));
    for e in fs::read_dir(from).unwrap_or_else(|e| die(format!("{}: {e}", from.display()))).flatten() {
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            copy_tree(&src, &dst);
        } else {
            fs::copy(&src, &dst).unwrap_or_else(|e| die(format!("copy {}: {e}", src.display())));
        }
    }
}

/// (find -type f | wc -l, du -sk): regular files below p, and the 1 KiB blocks p uses
fn usage(p: &Path) -> (u64, u64) {
    fn walk(p: &Path, files: &mut u64, blocks: &mut u64) {
        let Ok(m) = fs::symlink_metadata(p) else { return };
        *blocks += m.blocks(); // 512-byte units
        if m.is_file() {
            *files += 1;
        } else if m.is_dir() {
            for e in fs::read_dir(p).into_iter().flatten().flatten() {
                walk(&e.path(), files, blocks);
            }
        }
    }
    let (mut files, mut blocks) = (0, 0);
    walk(p, &mut files, &mut blocks);
    (files, blocks.div_ceil(2))
}
