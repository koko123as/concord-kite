//! x86_64 stand-in for files/bin/gidrun (a 224-byte hand-written aarch64 ELF) for the emulator
//! workflow only (.github/workflows/emulator.yml): the x86_64 AVD cannot run the shipped aarch64
//! binaries. Same three system calls as the original (disassembled at 0x78-0xdc): setgroups(1,
//! [3005]), setresgid(3005, 3005, 3005), execve(argv[1], argv[1..], envp); any failure exits 127.

use std::os::unix::process::CommandExt;

const GID: u32 = 3005;

extern "C" {
    fn setgroups(size: usize, list: *const u32) -> i32;
    fn setresgid(rgid: u32, egid: u32, sgid: u32) -> i32;
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(prog) = args.next() else {
        std::process::exit(127)
    };
    let groups = [GID];
    // SAFETY: plain system calls on a local array
    if unsafe { setgroups(1, groups.as_ptr()) } != 0 || unsafe { setresgid(GID, GID, GID) } != 0 {
        std::process::exit(127);
    }
    // execve with the same argv[0] the original passes (argv[1] itself)
    let _ = std::process::Command::new(&prog)
        .arg0(&prog)
        .args(args)
        .exec();
    std::process::exit(127);
}
