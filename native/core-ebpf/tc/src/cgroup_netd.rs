//! A3 ND: taking a socket-address hook over from Android netd's pass-through placeholder and giving
//! it back (sing-ebpf 57b271b `internal/core/cgroup_netd.go:73-270, :336-394`, `loader.go:26-83,
//! :179-232`).
//!
//! Android 15 netd holds the root cgroup's connect / sendmsg / recvmsg hooks in single-program mode
//! with a `return 1` program; the interception backend may replace exactly that owner and restores
//! it on detach. Every other owner is kept and named in the occupied error.
//!
//! Behaviour list (each has a test in `cgroup_netd_tests.rs`):
//! - ND1 straight-line register moves ending in `exit` with r0 = 1 always allow (both ALU widths,
//!   the verifier's zero-extension); any load, store, call, branch or other ALU op does work
//!   (:227-259).
//! - ND2 the verdict over the translated instructions: unreadable / zero total → unknown; more than
//!   8 → known with `<n> translated instructions`; withheld (no buffer) → unknown; always-allow →
//!   pass-through; else known with the instructions (:156-179). Divergence (推断): the instruction
//!   summary is `code/dst/src/off/imm` per instruction, not cilium's disassembly.
//! - ND3 only a single owner of a takeable hook whose flags have no BPF_F_ALLOW_MULTI is examined
//!   (unreadable flags → kept without a reason) (:110-126).
//! - ND4 an examined owner is displaced when it is a pass-through, or when its instructions are
//!   withheld and it is netd's pinned program; otherwise it is kept with `the program on this hook
//!   does more than allow, so it is kept (<detail>)` or the unverifiable text (:128-149).
//! - ND5 the occupied error: `refusing to replace existing cgroup program owner on <attach type>
//!   (id=N name=X, …)[: <reason>]`; an owner whose name cannot be read is `id=N` (loader.go:26-83).
//! - ND6 the restore puts the displaced owner back with its flags when the hook is empty or still
//!   ours alone; when the hook cannot be queried ours is detached first (ENOENT ignored); another
//!   owner is left alone and the displaced program just closed; a failed replace is `restore
//!   displaced cgroup program: attach program: …` and keeps it for a retry (:350-394).

use core_ebpf_loader::plan::CgroupSlot;
use core_ebpf_probe::go_errno::go_errno_text;

use crate::cgroup_attach_prod::ERR_CGROUP_HOOK_OCCUPIED;
use crate::error::KernelError;

/// cgroup_netd.go:76 `maxPassThroughInstructions`
pub const MAX_PASS_THROUGH_INSTRUCTIONS: usize = 8;
/// cgroup_netd.go:81
pub const ERR_OWNER_HAS_EFFECT: &str = "the program on this hook does more than allow, so it is kept";
/// cgroup_netd.go:84-85
pub const ERR_OWNER_UNVERIFIABLE: &str = "the kernel withholds the instructions of the program on this hook and it is not Android netd's pinned program for it, so it is kept";
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

/// One translated instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawInsn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl RawInsn {
    /// The native-endian 8-byte encoding.
    pub fn decode(b: &[u8]) -> Self {
        RawInsn {
            code: b[0],
            dst: b[1] & 0x0f,
            src: b[1] >> 4,
            off: i16::from_ne_bytes([b[2], b[3]]),
            imm: i32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

const CLASS_ALU: u8 = 0x04;
const CLASS_JMP: u8 = 0x05;
const CLASS_ALU64: u8 = 0x07;
const OP_MOV: u8 = 0xb0;
const OP_EXIT: u8 = 0x90;
const SRC_X: u8 = 0x08;

/// ND1: cgroup_netd.go:227-259 `instructionsAlwaysAllow`.
pub fn instructions_always_allow(insns: &[RawInsn]) -> bool {
    let mut known = [false; 11];
    let mut value = [0u64; 11];
    for (i, insn) in insns.iter().enumerate() {
        let class = insn.code & 0x07;
        match class {
            CLASS_ALU | CLASS_ALU64 => {
                if insn.code & 0xf0 != OP_MOV || insn.off != 0 || insn.dst > 9 {
                    return false;
                }
                let (mut result, result_known) = if insn.code & SRC_X == 0 {
                    (insn.imm as i64 as u64, true)
                } else {
                    if insn.src > 10 {
                        return false;
                    }
                    (value[insn.src as usize], known[insn.src as usize])
                };
                if class == CLASS_ALU {
                    result = u64::from(result as u32);
                }
                value[insn.dst as usize] = result;
                known[insn.dst as usize] = result_known;
            }
            CLASS_JMP => {
                return insn.code & 0xf0 == OP_EXIT && i == insns.len() - 1 && known[0] && value[0] == 1;
            }
            _ => return false,
        }
    }
    false
}

/// cgroup_netd.go:150-155 `passThroughVerdict`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PassThroughVerdict {
    pub pass_through: bool,
    /// false when the kernel did not disclose the instructions
    pub known: bool,
    pub detail: String,
}

fn summary(insns: &[RawInsn]) -> String {
    let parts: Vec<String> = insns
        .iter()
        .map(|i| format!("code={:#04x} dst=r{} src=r{} off={} imm={}", i.code, i.dst, i.src, i.off, i.imm))
        .collect();
    format!("[{}]", parts.join("; "))
}

/// ND2: cgroup_netd.go:156-179 `inspectPassThrough` over `readTranslatedInstructions`'s answer
/// `(instructions, total)` (`None` instructions: withheld or longer than the limit).
pub fn pass_through_verdict(read: Result<(Option<Vec<RawInsn>>, usize), i32>) -> PassThroughVerdict {
    match read {
        Err(_) | Ok((_, 0)) => PassThroughVerdict::default(),
        Ok((_, total)) if total > MAX_PASS_THROUGH_INSTRUCTIONS => {
            PassThroughVerdict { known: true, detail: format!("{total} translated instructions"), ..Default::default() }
        }
        Ok((None, _)) => PassThroughVerdict::default(),
        Ok((Some(insns), _)) if instructions_always_allow(&insns) => {
            PassThroughVerdict { pass_through: true, known: true, detail: String::new() }
        }
        Ok((Some(insns), _)) => PassThroughVerdict {
            known: true,
            detail: format!("instructions {}", summary(&insns)),
            ..Default::default()
        },
    }
}

/// ND4: cgroup_netd.go:128-149 — `Ok(())` displaces, `Err(reason)` keeps.
pub fn displace_decision(verdict: &PassThroughVerdict, netd_pinned: impl FnOnce() -> bool) -> Result<(), String> {
    match verdict {
        PassThroughVerdict { known: true, pass_through: true, .. } => Ok(()),
        PassThroughVerdict { known: true, detail, .. } => Err(format!("{ERR_OWNER_HAS_EFFECT} ({detail})")),
        _ if netd_pinned() => Ok(()),
        _ => Err(ERR_OWNER_UNVERIFIABLE.to_owned()),
    }
}

/// ND3: cgroup_netd.go:110-126 — whether the owners are examined at all.
pub fn owner_examined(owners: &[u32], takeable: bool, hook_flags: Result<u32, i32>) -> Option<u32> {
    if owners.len() != 1 || !takeable {
        return None;
    }
    match hook_flags {
        Ok(f) if f & BPF_F_ALLOW_MULTI == 0 => Some(f),
        _ => None,
    }
}

/// ND5: loader.go:26-39 `describeCgroupProgram`.
pub fn describe_program(id: u32, name: Option<&str>) -> String {
    match name {
        Some(n) if !n.is_empty() => format!("id={id} name={n}"),
        _ => format!("id={id}"),
    }
}

/// ND5: loader.go:58-67 `cgroupHookOccupiedError.Error`.
pub fn hook_occupied_message(attach_name: &str, owners: &[String], reason: Option<&str>) -> String {
    let mut m = format!("{ERR_CGROUP_HOOK_OCCUPIED} on {attach_name}");
    if !owners.is_empty() {
        m += &format!(" ({})", owners.join(", "));
    }
    if let Some(r) = reason {
        m += &format!(": {r}");
    }
    m
}

/// ND6: what `restoreDisplacedCgroupOwner` does after its query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreStep {
    /// detach ours first (the hook could not be queried), then put the owner back
    DetachThenRestore,
    /// put the owner back (empty hook, or ours is the single owner)
    Restore,
    /// another owner holds the hook: close the displaced program only
    LeaveAlone,
}

/// ND6: cgroup_netd.go:356-367.
pub fn restore_step(query: Result<Vec<u32>, i32>, ours: Option<u32>) -> RestoreStep {
    match query {
        Err(_) => RestoreStep::DetachThenRestore,
        Ok(ids) if ids.is_empty() => RestoreStep::Restore,
        // programHasID: an unreadable id of ours is assumed to be the owner (:381-392)
        Ok(ids) if ids.len() == 1 && ours.is_none_or(|o| o == ids[0]) => RestoreStep::Restore,
        Ok(_) => RestoreStep::LeaveAlone,
    }
}

/// ND6: the replace error.
pub fn restore_error(errno: i32) -> KernelError {
    KernelError {
        errno: Some(errno),
        message: format!("restore displaced cgroup program: attach program: {}", go_errno_text(errno as i64)),
    }
}

/// Whether netd's hook takeover applies to `slot` (cgroup_netd.go:56-63).
pub fn takeable(slot: CgroupSlot) -> bool {
    crate::cgroup_prepare_prod::netd_hook_pin_prefix(slot).is_some()
}

#[cfg(test)]
#[path = "cgroup_netd_tests.rs"]
mod tests;
