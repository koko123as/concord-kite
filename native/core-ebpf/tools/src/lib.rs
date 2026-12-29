//! `concord tools ebpf` on the running system (sing-box `cmd/sing-box/cmd_tools_ebpf.go` with
//! sing-ebpf's real implementations behind it).
//!
//! The command itself (flags, output, exit codes) is `core_ebpf_config::tools::run_ebpf_tool`; this
//! crate gives it [`SystemTools`], the [`EbpfTools`] that asks the kernel, and [`run`], the entry the
//! core's `ToolCommand` calls (native/core-ebpf/ext). It does not depend on the core, so it is
//! tested in the native/core-ebpf workspace.
//!
//! Wired: `status` (`core_ebpf_probe::SystemProber`, without eBPF objects until the loader is wired
//! in), `cleanup-tc` (rtnetlink with B1e instance slots) and the cgroup v2 root detection of
//! `reclaim`. Not yet ported (B1b / B1c): cgroup reclaim, redirect route reclaim and the shared
//! rewrite route_localnet restore; they fail with [`not_wired`] so `reclaim` reports them instead of
//! claiming success.

use std::ffi::OsString;
use std::io::Write;

use core_ebpf_config::kernel_probe::{probe_kernel, KernelProbeOptions, KernelProbeReport};
use core_ebpf_config::tc_cleanup::{cleanup_stale_tc_filters, SlotError, TcCleanupReport};
use core_ebpf_config::tools::{run_ebpf_tool, EbpfTools};
use core_ebpf_probe::tc::{NetlinkTcCleanup, SlotAcquirer};
use core_ebpf_probe::SystemProber;
use core_ebpf_runtime_core::ownership::{self, InstanceSlot};

pub use core_ebpf_config::tools::TOOL_NAME;

/// The error of a `reclaim` step whose system side is not ported yet (B1b / B1c).
pub fn not_wired(step: &str) -> String {
    format!("{step}: not available in this build")
}

/// B1e `ownership::acquire_instance_slot_at` for cleanup-tc (the name is already the slot's own).
#[derive(Debug, Default, Clone, Copy)]
pub struct OwnershipSlots;

impl SlotAcquirer for OwnershipSlots {
    type Slot = InstanceSlot;
    fn acquire(&mut self, name: &str, index: usize) -> Result<InstanceSlot, SlotError> {
        let name = name.to_string();
        ownership::acquire_instance_slot_at(&move |_| name.clone(), index as i64).map_err(|e| match e {
            ownership::SlotError::Busy => SlotError::Busy,
            other => SlotError::Other(other.to_string()),
        })
    }
    fn release(&mut self, mut slot: InstanceSlot) -> Result<(), String> {
        slot.close();
        Ok(())
    }
}

/// The [`EbpfTools`] of the running system.
#[derive(Debug, Default)]
pub struct SystemTools {
    prober: SystemProber,
}

impl EbpfTools for SystemTools {
    fn probe_kernel(&mut self, options: &KernelProbeOptions) -> Result<KernelProbeReport, String> {
        probe_kernel(options, &mut self.prober)
    }
    fn detect_cgroup2_root(&mut self) -> Result<String, String> {
        core_ebpf_probe::cgroup::detect_cgroup2_root()
    }
    fn reclaim_cgroup(&mut self, _cgroup_path: &str) -> Result<(), String> {
        Err(not_wired("reclaim cgroup"))
    }
    fn reclaim_redirect_routes(&mut self) -> Result<(), String> {
        Err(not_wired("reclaim redirect routes"))
    }
    fn reclaim_shared_rewrite_localnet(&mut self) -> Result<(), String> {
        Err(not_wired("reclaim shared rewrite route_localnet"))
    }
    fn cleanup_stale_tc_filters(&mut self, interface_name: &str, apply: bool) -> Result<TcCleanupReport, String> {
        cleanup_stale_tc_filters(&mut NetlinkTcCleanup { slots: OwnershipSlots }, interface_name, apply)
    }
}

/// The arguments after `ebpf` as UTF-8; a non-UTF-8 argument is refused like a bad flag value.
pub fn utf8_args(args: Vec<OsString>) -> Result<Vec<String>, String> {
    args.into_iter()
        .map(|a| a.into_string().map_err(|a| format!("invalid argument {:?}", a.to_string_lossy())))
        .collect()
}

/// `concord tools ebpf <args>` with the given tools and streams; returns the exit code.
pub fn run_with(args: Vec<OsString>, tools: &mut dyn EbpfTools, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    match utf8_args(args) {
        Ok(args) => run_ebpf_tool(&args, tools, stdout, stderr),
        Err(e) => {
            let _ = writeln!(stderr, "[ERROR] {e}");
            1
        }
    }
}

/// `concord tools ebpf <args>` on the running system.
pub fn run(args: Vec<OsString>) -> i32 {
    let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
    run_with(args, &mut SystemTools::default(), &mut stdout.lock(), &mut stderr.lock())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn help_without_arguments() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run_with(os(&[]), &mut SystemTools::default(), &mut out, &mut err), 0);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("status"), "{out}");
        assert!(err.is_empty());
    }

    #[test]
    fn non_utf8_argument_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = vec![OsString::from("status"), OsString::from_vec(vec![b'-', 0xff])];
        assert_eq!(run_with(args, &mut SystemTools::default(), &mut out, &mut err), 1);
        assert!(String::from_utf8(err).unwrap().starts_with("[ERROR] invalid argument"));
    }

    #[test]
    fn unported_reclaim_steps_fail() {
        let mut t = SystemTools::default();
        assert_eq!(t.reclaim_cgroup("/").unwrap_err(), "reclaim cgroup: not available in this build");
        assert!(t.reclaim_redirect_routes().is_err());
        assert!(t.reclaim_shared_rewrite_localnet().is_err());
    }

    // an instance slot taken through OwnershipSlots is busy for a second taker until released
    #[test]
    fn ownership_slots_busy_until_released() {
        let name = format!("@kite-ebpf-tools-test-{}", std::process::id());
        let mut s = OwnershipSlots;
        let held = s.acquire(&name, 0).unwrap();
        assert_eq!(s.acquire(&name, 0).unwrap_err(), SlotError::Busy);
        s.release(held).unwrap();
        s.acquire(&name, 0).unwrap();
    }
}
