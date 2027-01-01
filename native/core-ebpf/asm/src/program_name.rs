//! sing-ebpf `program_name.go`: kernel names of the programs assembled here, the one table
//! the user space (`core-ebpf-selfbypass::kernel::program_name`) and the ABI checks read.

/// `self_bypass.go` socket-create hook.
pub const SELF_CREATE: &str = "sb_self_create";
/// `self_bypass.go` socket-release hook.
pub const SELF_RELEASE: &str = "sb_self_release";
pub const SELF_CONNECT4: &str = "sb_self_conn4";
pub const SELF_CONNECT6: &str = "sb_self_conn6";
pub const SELF_SENDMSG4: &str = "sb_self_send4";
pub const SELF_SENDMSG6: &str = "sb_self_send6";
pub const PROCESS_CONNECT4: &str = "sb_proc_conn4";
pub const PROCESS_CONNECT6: &str = "sb_proc_conn6";
pub const PROCESS_SENDMSG4: &str = "sb_proc_send4";
pub const PROCESS_SENDMSG6: &str = "sb_proc_send6";
pub const PROCESS_RELEASE: &str = "sb_proc_release";
/// `cgroup_maps.go::probeSocketReleaseSupport`.
pub const RELEASE_PROBE: &str = "sb_rel_probe";
/// `cgroup_netd.go` netd placeholder.
pub const HOOK_ALLOW: &str = "sb_hook_allow";

/// Every program sing-ebpf assembles in Go (`asm`), in `program_name.go` order.
pub const ASM_PROGRAM_NAMES: &[&str] = &[
    SELF_CREATE,
    SELF_RELEASE,
    SELF_CONNECT4,
    SELF_CONNECT6,
    SELF_SENDMSG4,
    SELF_SENDMSG6,
    PROCESS_CONNECT4,
    PROCESS_CONNECT6,
    PROCESS_SENDMSG4,
    PROCESS_SENDMSG6,
    PROCESS_RELEASE,
    RELEASE_PROBE,
    HOOK_ALLOW,
];

// BPF_OBJ_NAME_LEN is 16 (15 bytes and the NUL)
const _: () = assert!(all_short(0));
const fn all_short(i: usize) -> bool {
    i == ASM_PROGRAM_NAMES.len() || (ASM_PROGRAM_NAMES[i].len() <= 15 && all_short(i + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_upstream() {
        let mut seen = std::collections::HashSet::new();
        for n in ASM_PROGRAM_NAMES {
            assert!(seen.insert(n), "{n} twice");
            assert!(n.starts_with("sb_"), "{n}");
        }
        assert_eq!(ASM_PROGRAM_NAMES.len(), 13);
    }
}
