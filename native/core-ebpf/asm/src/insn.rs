//! A small label-resolving BPF assembler with the vocabulary of cilium/ebpf `asm`, enough to
//! write the instruction sequences sing-ebpf builds in Go one-to-one.
//!
//! Every instruction is the kernel's 8-byte `struct bpf_insn` (`code`, `dst_reg:4`,
//! `src_reg:4`, `off`, `imm`); `LoadMapPtr` / `LoadImm64` occupy two slots. Jumps name a label;
//! [`Program::assemble`] resolves each to the slot offset the kernel expects.

use std::collections::HashMap;
use std::fmt;

/// BPF registers (`asm.R0`..`asm.R10`, `asm.RFP` = R10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reg {
    R0 = 0,
    R1 = 1,
    R2 = 2,
    R3 = 3,
    R4 = 4,
    R5 = 5,
    R6 = 6,
    R7 = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
}

/// `asm.RFP`: the read-only frame pointer.
pub const RFP: Reg = Reg::R10;

/// Memory access sizes (`asm.Byte` .. `asm.DWord`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Byte,
    Half,
    Word,
    DWord,
}

impl Size {
    const fn bits(self) -> u8 {
        match self {
            Size::Word => 0x00,
            Size::Half => 0x08,
            Size::Byte => 0x10,
            Size::DWord => 0x18,
        }
    }
}

// Instruction classes.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_ALU: u8 = 0x04;
const BPF_ALU64: u8 = 0x07;
const BPF_END: u8 = 0xd0;
const BPF_TO_BE: u8 = 0x08;
// Modes.
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
// Sources.
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
// ALU operations.
const BPF_ADD: u8 = 0x00;
const BPF_SUB: u8 = 0x10;
const BPF_OR: u8 = 0x40;
const BPF_AND: u8 = 0x50;
const BPF_LSH: u8 = 0x60;
const BPF_RSH: u8 = 0x70;
const BPF_MOV: u8 = 0xb0;
// Jump operations.
const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_JGE: u8 = 0x30;
const BPF_JSET: u8 = 0x40;
const BPF_JNE: u8 = 0x50;
const BPF_JLT: u8 = 0xa0;
const BPF_JLE: u8 = 0xb0;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

/// `BPF_PSEUDO_MAP_FD`: `ld_imm64` source register for a map file descriptor.
pub const BPF_PSEUDO_MAP_FD: u8 = 1;
/// `BPF_PSEUDO_KFUNC_CALL`: call source register for a kernel function BTF id.
pub const BPF_PSEUDO_KFUNC_CALL: u8 = 2;

/// Helper function ids used by the sing-ebpf assembled programs (`asm.Fn*`).
pub mod func {
    pub const MAP_LOOKUP_ELEM: i32 = 1;
    pub const MAP_UPDATE_ELEM: i32 = 2;
    pub const MAP_DELETE_ELEM: i32 = 3;
    pub const KTIME_GET_NS: i32 = 5;
    pub const GET_CURRENT_PID_TGID: i32 = 14;
    pub const GET_CURRENT_UID_GID: i32 = 15;
    pub const REDIRECT: i32 = 23;
    pub const GET_SOCKET_COOKIE: i32 = 46;
    pub const GET_SOCKOPT: i32 = 57;
    pub const SK_STORAGE_GET: i32 = 107;
    pub const SEQ_WRITE: i32 = 127;
    pub const REDIRECT_PEER: i32 = 155;
    pub const GET_NETNS_COOKIE: i32 = 122;
    pub const KTIME_GET_COARSE_NS: i32 = 160;
}

/// One raw `struct bpf_insn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RawInsn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl RawInsn {
    /// The little-endian (bpfel) encoding.
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0] = self.code;
        out[1] = (self.dst & 0x0f) | ((self.src & 0x0f) << 4);
        out[2..4].copy_from_slice(&self.off.to_le_bytes());
        out[4..8].copy_from_slice(&self.imm.to_le_bytes());
        out
    }
}

/// An instruction before label resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    raw: RawInsn,
    /// The second slot of a 64-bit immediate load.
    wide: Option<RawInsn>,
    /// The label this instruction defines (`WithSymbol`).
    symbol: Option<String>,
    /// The label a jump goes to (`.Label` / jump with a label argument).
    target: Option<String>,
}

impl Insn {
    const fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self { raw: RawInsn { code, dst, src, off, imm }, wide: None, symbol: None, target: None }
    }

    /// `.WithSymbol(name)`: this instruction defines the label `name`.
    pub fn sym(mut self, name: &str) -> Self {
        self.symbol = Some(name.to_owned());
        self
    }

    /// Slots the instruction occupies.
    pub fn slots(&self) -> usize {
        if self.wide.is_some() {
            2
        } else {
            1
        }
    }

    pub fn raw_insn(&self) -> RawInsn {
        self.raw
    }
}

fn alu(op: u8, src: u8, dst: Reg, s: u8, imm: i32) -> Insn {
    Insn::raw(BPF_ALU64 | op | src, dst as u8, s, 0, imm)
}

/// `asm.Mov.Imm` / `asm.Mov.Reg` and the other 64-bit ALU operations.
#[derive(Clone, Copy, Debug)]
pub enum Alu {
    Mov,
    Add,
    Sub,
    And,
    Or,
    LSh,
    RSh,
}

impl Alu {
    const fn op(self) -> u8 {
        match self {
            Alu::Mov => BPF_MOV,
            Alu::Add => BPF_ADD,
            Alu::Sub => BPF_SUB,
            Alu::And => BPF_AND,
            Alu::Or => BPF_OR,
            Alu::LSh => BPF_LSH,
            Alu::RSh => BPF_RSH,
        }
    }
    pub fn imm(self, dst: Reg, imm: i32) -> Insn {
        alu(self.op(), BPF_K, dst, 0, imm)
    }
    pub fn reg(self, dst: Reg, src: Reg) -> Insn {
        alu(self.op(), BPF_X, dst, src as u8, 0)
    }
}

/// Conditional and unconditional jumps (`asm.JEq` ..), always to a label.
#[derive(Clone, Copy, Debug)]
pub enum Jmp {
    JEq,
    JNE,
    JGT,
    JGE,
    JLT,
    JLE,
    JSet,
}

impl Jmp {
    const fn op(self) -> u8 {
        match self {
            Jmp::JEq => BPF_JEQ,
            Jmp::JNE => BPF_JNE,
            Jmp::JGT => BPF_JGT,
            Jmp::JGE => BPF_JGE,
            Jmp::JLT => BPF_JLT,
            Jmp::JLE => BPF_JLE,
            Jmp::JSet => BPF_JSET,
        }
    }
    pub fn imm(self, dst: Reg, imm: i32, label: &str) -> Insn {
        let mut i = Insn::raw(BPF_JMP | self.op() | BPF_K, dst as u8, 0, 0, imm);
        i.target = Some(label.to_owned());
        i
    }
    pub fn reg(self, dst: Reg, src: Reg, label: &str) -> Insn {
        let mut i = Insn::raw(BPF_JMP | self.op() | BPF_X, dst as u8, src as u8, 0, 0);
        i.target = Some(label.to_owned());
        i
    }
}

/// `asm.HostTo(asm.BE, dst, size)` on a little-endian host: the classic `BPF_END | BPF_TO_BE`
/// instruction (valid before BPF ISA v4), `bits` = 16, 32 or 64.
pub fn host_to_be(dst: Reg, bits: i32) -> Insn {
    Insn::raw(BPF_ALU | BPF_END | BPF_TO_BE, dst as u8, 0, 0, bits)
}

/// `asm.Ja.Label(label)`.
pub fn ja(label: &str) -> Insn {
    let mut i = Insn::raw(BPF_JMP | BPF_JA, 0, 0, 0, 0);
    i.target = Some(label.to_owned());
    i
}

/// `asm.FnX.Call()`: a helper call.
pub fn call(helper: i32) -> Insn {
    Insn::raw(BPF_JMP | BPF_CALL, 0, 0, 0, helper)
}

/// A kfunc call (`BPF_PSEUDO_KFUNC_CALL`, `imm` = the function's BTF id, `off` = the index of
/// the BTF object fd in `fd_array`, 0 for vmlinux).
pub fn call_kfunc(btf_id: i32, btf_fd_index: i16) -> Insn {
    Insn::raw(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_KFUNC_CALL, btf_fd_index, btf_id)
}

/// `asm.Return()`.
pub fn exit() -> Insn {
    Insn::raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
}

/// `asm.LoadMem(dst, src, off, size)`.
pub fn load_mem(dst: Reg, src: Reg, off: i16, size: Size) -> Insn {
    Insn::raw(BPF_LDX | BPF_MEM | size.bits(), dst as u8, src as u8, off, 0)
}

/// `asm.StoreMem(dst, off, src, size)`.
pub fn store_mem(dst: Reg, off: i16, src: Reg, size: Size) -> Insn {
    Insn::raw(BPF_STX | BPF_MEM | size.bits(), dst as u8, src as u8, off, 0)
}

/// `asm.StoreImm(dst, off, imm, size)`.
pub fn store_imm(dst: Reg, off: i16, imm: i32, size: Size) -> Insn {
    Insn::raw(BPF_ST | BPF_MEM | size.bits(), dst as u8, 0, off, imm)
}

fn ld_imm64(dst: Reg, src: u8, value: u64) -> Insn {
    let mut i = Insn::raw(BPF_LD | BPF_IMM | Size::DWord.bits(), dst as u8, src, 0, value as u32 as i32);
    i.wide = Some(RawInsn { imm: (value >> 32) as u32 as i32, ..RawInsn::default() });
    i
}

/// `asm.LoadImm(dst, value, asm.DWord)`.
pub fn load_imm64(dst: Reg, value: u64) -> Insn {
    ld_imm64(dst, 0, value)
}

/// `asm.LoadMapPtr(dst, fd)`.
pub fn load_map_ptr(dst: Reg, fd: i32) -> Insn {
    ld_imm64(dst, BPF_PSEUDO_MAP_FD, fd as u32 as u64)
}

/// An assembly error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsmError {
    /// A jump names a label nothing defines.
    UnknownLabel(String),
    /// Two instructions define the same label.
    DuplicateLabel(String),
    /// A jump distance does not fit in 16 bits.
    JumpRange(String),
}

impl fmt::Display for AsmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AsmError::UnknownLabel(l) => write!(f, "unknown label {l}"),
            AsmError::DuplicateLabel(l) => write!(f, "duplicate label {l}"),
            AsmError::JumpRange(l) => write!(f, "jump to {l} out of range"),
        }
    }
}

impl std::error::Error for AsmError {}

/// An instruction sequence (`asm.Instructions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Program(pub Vec<Insn>);

impl Program {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn push(&mut self, i: Insn) -> &mut Self {
        self.0.push(i);
        self
    }

    pub fn extend<I: IntoIterator<Item = Insn>>(&mut self, i: I) -> &mut Self {
        self.0.extend(i);
        self
    }

    /// Prepends `prefix` (a guard in front of an existing program, like
    /// `append(guard, spec.Instructions...)`).
    pub fn prepend(&mut self, prefix: Program) -> &mut Self {
        let mut v = prefix.0;
        v.append(&mut self.0);
        self.0 = v;
        self
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Resolves the labels and returns the raw kernel instructions.
    pub fn assemble(&self) -> Result<Vec<RawInsn>, AsmError> {
        let mut slot_of = HashMap::new();
        let mut slot = 0usize;
        for i in &self.0 {
            if let Some(s) = &i.symbol {
                if slot_of.insert(s.clone(), slot).is_some() {
                    return Err(AsmError::DuplicateLabel(s.clone()));
                }
            }
            slot += i.slots();
        }
        let mut out = Vec::with_capacity(slot);
        let mut slot = 0usize;
        for i in &self.0 {
            let mut raw = i.raw;
            if let Some(t) = &i.target {
                let target = *slot_of.get(t).ok_or_else(|| AsmError::UnknownLabel(t.clone()))?;
                let delta = target as i64 - (slot as i64 + 1);
                raw.off = i16::try_from(delta).map_err(|_| AsmError::JumpRange(t.clone()))?;
            }
            out.push(raw);
            if let Some(w) = i.wide {
                out.push(w);
            }
            slot += i.slots();
        }
        Ok(out)
    }

    /// The little-endian byte image the kernel loads (`BPF_PROG_LOAD` `insns`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, AsmError> {
        Ok(self.assemble()?.into_iter().flat_map(RawInsn::to_le_bytes).collect())
    }
}

impl FromIterator<Insn> for Program {
    fn from_iter<T: IntoIterator<Item = Insn>>(iter: T) -> Self {
        Program(iter.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_like_the_kernel() {
        // r0 = 1; exit
        let p: Program = [Alu::Mov.imm(Reg::R0, 1), exit()].into_iter().collect();
        assert_eq!(p.to_bytes().unwrap(), vec![0xb7, 0, 0, 0, 1, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0]);
        // *(u64 *)(r10 - 8) = r0
        assert_eq!(store_mem(RFP, -8, Reg::R0, Size::DWord).raw.to_le_bytes(), [0x7b, 0x0a, 0xf8, 0xff, 0, 0, 0, 0]);
        // r2 = *(u64 *)(r6 + 64)
        assert_eq!(load_mem(Reg::R2, Reg::R6, 64, Size::DWord).raw.to_le_bytes(), [0x79, 0x62, 64, 0, 0, 0, 0, 0]);
        // *(u32 *)(r10 - 12) = 1
        assert_eq!(store_imm(RFP, -12, 1, Size::Word).raw.to_le_bytes(), [0x62, 0x0a, 0xf4, 0xff, 1, 0, 0, 0]);
        // r1 = r6 ; r0 >>= 32 ; call 14
        assert_eq!(Alu::Mov.reg(Reg::R1, Reg::R6).raw.to_le_bytes(), [0xbf, 0x61, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Alu::RSh.imm(Reg::R0, 32).raw.to_le_bytes(), [0x77, 0, 0, 0, 32, 0, 0, 0]);
        assert_eq!(call(func::GET_CURRENT_PID_TGID).raw.to_le_bytes(), [0x85, 0, 0, 0, 14, 0, 0, 0]);
        // r0 = be32 r0
        assert_eq!(host_to_be(Reg::R0, 32).raw.to_le_bytes(), [0xdc, 0, 0, 0, 32, 0, 0, 0]);
        // r1 = 0x1122334455667788 ll
        let wide: Program = [load_imm64(Reg::R1, 0x1122_3344_5566_7788)].into_iter().collect();
        assert_eq!(
            wide.to_bytes().unwrap(),
            vec![0x18, 0x01, 0, 0, 0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0, 0x44, 0x33, 0x22, 0x11]
        );
    }

    #[test]
    fn map_pointer_is_two_slots_and_jumps_count_them() {
        let p: Program = [
            Jmp::JEq.imm(Reg::R0, 0, "out"),
            load_map_ptr(Reg::R1, 7),
            Alu::Mov.imm(Reg::R0, 1).sym("out"),
            exit(),
        ]
        .into_iter()
        .collect();
        let raw = p.assemble().unwrap();
        assert_eq!(raw.len(), 5);
        assert_eq!(raw[0].off, 2);
        assert_eq!(raw[1].code, 0x18);
        assert_eq!(raw[1].src, BPF_PSEUDO_MAP_FD);
        assert_eq!(raw[1].imm, 7);
        assert_eq!(raw[2], RawInsn::default());
    }

    #[test]
    fn label_errors() {
        let p: Program = [ja("nowhere"), exit()].into_iter().collect();
        assert_eq!(p.assemble(), Err(AsmError::UnknownLabel("nowhere".into())));
        let p: Program = [exit().sym("a"), exit().sym("a")].into_iter().collect();
        assert_eq!(p.assemble(), Err(AsmError::DuplicateLabel("a".into())));
    }

    #[test]
    fn kfunc_call_encoding() {
        let raw = call_kfunc(12345, 0).raw;
        assert_eq!(raw.code, 0x85);
        assert_eq!(raw.src, BPF_PSEUDO_KFUNC_CALL);
        assert_eq!(raw.imm, 12345);
    }
}
