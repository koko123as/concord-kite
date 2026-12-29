//! A minimal eBPF instruction builder with symbolic jumps, mirroring the subset of
//! cilium/ebpf `asm` that sing-ebpf's hand-written programs use (`asm.Instructions`,
//! `Instruction.WithSymbol`, jump references, `LoadMapPtr`, `Instructions.Marshal`).
//!
//! Programs are kept as a list of [`Insn`] whose jumps name a label; [`marshal`] resolves the
//! labels to raw-slot offsets (a 64-bit immediate load occupies two slots) and encodes the
//! bytes for the requested byte order, failing like cilium on an unknown or duplicate label.

use std::fmt;

/// cilium `asm.Register`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reg(pub u8);

pub const R0: Reg = Reg(0);
pub const R1: Reg = Reg(1);
pub const R2: Reg = Reg(2);
pub const R3: Reg = Reg(3);
pub const R4: Reg = Reg(4);
pub const R5: Reg = Reg(5);
pub const R6: Reg = Reg(6);
pub const R7: Reg = Reg(7);
/// cilium `asm.RFP` (R10, the read-only frame pointer).
pub const RFP: Reg = Reg(10);

/// cilium `asm.Size`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Byte,
    Half,
    Word,
    DWord,
}

impl Size {
    fn bits(self) -> u8 {
        match self {
            Size::Word => 0x00,
            Size::Half => 0x08,
            Size::Byte => 0x10,
            Size::DWord => 0x18,
        }
    }
    fn width(self) -> i64 {
        match self {
            Size::Byte => 8,
            Size::Half => 16,
            Size::Word => 32,
            Size::DWord => 64,
        }
    }
}

/// cilium `asm.BuiltinFunc` values used by the programs here (kernel `enum bpf_func_id`).
pub mod helper {
    pub const MAP_LOOKUP_ELEM: i32 = 1;
    pub const MAP_UPDATE_ELEM: i32 = 2;
    pub const MAP_DELETE_ELEM: i32 = 3;
    pub const GET_CURRENT_PID_TGID: i32 = 14;
    pub const GET_CURRENT_UID_GID: i32 = 15;
    pub const GET_SOCKET_COOKIE: i32 = 46;
    pub const SK_STORAGE_GET: i32 = 107;
    pub const GETSOCKOPT: i32 = 57;
}

// Instruction classes and operation bits (include/uapi/linux/bpf.h, bpf_common.h).
const CLASS_LD: u8 = 0x00;
const CLASS_LDX: u8 = 0x01;
const CLASS_ST: u8 = 0x02;
const CLASS_STX: u8 = 0x03;
const CLASS_ALU: u8 = 0x04;
const CLASS_JMP: u8 = 0x05;
const CLASS_ALU64: u8 = 0x07;
const MODE_IMM: u8 = 0x00;
const MODE_MEM: u8 = 0x60;
const SRC_K: u8 = 0x00;
const SRC_X: u8 = 0x08;

/// ALU operations (`BPF_ADD` …).
pub mod alu {
    pub const ADD: u8 = 0x00;
    pub const OR: u8 = 0x40;
    pub const AND: u8 = 0x50;
    pub const RSH: u8 = 0x70;
    pub const MOV: u8 = 0xb0;
    /// `BPF_END`; with `BPF_TO_BE` (the X source bit) in the class `BPF_ALU`.
    pub const END: u8 = 0xd0;
}

/// Jump operations (`BPF_JA` …).
pub mod jmp {
    pub const JA: u8 = 0x00;
    pub const JEQ: u8 = 0x10;
    pub const JNE: u8 = 0x50;
    pub const CALL: u8 = 0x80;
    pub const EXIT: u8 = 0x90;
}

/// `BPF_PSEUDO_MAP_FD`: the source register of a map-pointer `lddw`.
pub const PSEUDO_MAP_FD: u8 = 1;

/// One instruction (cilium `asm.Instruction`): the opcode, registers, offset and constant,
/// plus the symbol it carries and the label a jump references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    pub op: u8,
    pub dst: Reg,
    pub src: Reg,
    pub off: i16,
    /// The immediate; the full 64 bits for a `lddw`.
    pub constant: i64,
    pub symbol: Option<String>,
    pub reference: Option<String>,
}

impl Insn {
    fn new(op: u8, dst: Reg, src: Reg, off: i16, constant: i64) -> Insn {
        Insn { op, dst, src, off, constant, symbol: None, reference: None }
    }

    /// cilium `Instruction.WithSymbol`.
    pub fn with_symbol(mut self, symbol: &str) -> Insn {
        self.symbol = Some(symbol.to_string());
        self
    }

    fn with_reference(mut self, label: &str) -> Insn {
        self.reference = Some(label.to_string());
        self
    }

    /// cilium `OpCode.Class`.
    pub fn class(&self) -> u8 {
        self.op & 0x07
    }

    /// cilium `Instruction.IsBuiltinCall`.
    pub fn is_builtin_call(&self) -> bool {
        self.op == CLASS_JMP | jmp::CALL && self.src.0 == 0
    }

    /// The helper a builtin call invokes.
    pub fn builtin(&self) -> Option<i32> {
        self.is_builtin_call().then_some(self.constant as i32)
    }

    /// cilium `OpCode.JumpOp` for a conditional or unconditional jump (not call / exit).
    pub fn jump_op(&self) -> Option<u8> {
        let op = self.op & 0xf0;
        (self.class() == CLASS_JMP && op != jmp::CALL && op != jmp::EXIT).then_some(op)
    }

    /// cilium `OpCode.ALUOp` for ALU / ALU64 instructions.
    pub fn alu_op(&self) -> Option<u8> {
        matches!(self.class(), CLASS_ALU | CLASS_ALU64).then_some(self.op & 0xf0)
    }

    /// cilium `Instruction.IsLoadFromMap` with `BPF_PSEUDO_MAP_FD`.
    pub fn is_load_map_ptr(&self) -> bool {
        self.op == CLASS_LD | MODE_IMM | Size::DWord.bits() && self.src.0 == PSEUDO_MAP_FD
    }

    /// Raw slots this instruction occupies (cilium `Instruction.Size` / 8).
    pub fn slots(&self) -> usize {
        if self.op == CLASS_LD | MODE_IMM | Size::DWord.bits() {
            2
        } else {
            1
        }
    }
}

impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "op={:#04x} dst=r{} src=r{} off={} imm={}",
            self.op, self.dst.0, self.src.0, self.off, self.constant
        )?;
        if let Some(r) = &self.reference {
            write!(f, " <{r}>")?;
        }
        Ok(())
    }
}

/// `asm.Mov.Reg(dst, src)` (64-bit).
pub fn mov_reg(dst: Reg, src: Reg) -> Insn {
    Insn::new(CLASS_ALU64 | alu::MOV | SRC_X, dst, src, 0, 0)
}

/// `asm.Mov.Imm(dst, imm)` (64-bit).
pub fn mov_imm(dst: Reg, imm: i32) -> Insn {
    Insn::new(CLASS_ALU64 | alu::MOV | SRC_K, dst, R0, 0, imm as i64)
}

/// `asm.Add.Imm`
pub fn add_imm(dst: Reg, imm: i32) -> Insn {
    Insn::new(CLASS_ALU64 | alu::ADD | SRC_K, dst, R0, 0, imm as i64)
}

/// `asm.And.Imm`
pub fn and_imm(dst: Reg, imm: i32) -> Insn {
    Insn::new(CLASS_ALU64 | alu::AND | SRC_K, dst, R0, 0, imm as i64)
}

/// `asm.Or.Imm`
pub fn or_imm(dst: Reg, imm: i32) -> Insn {
    Insn::new(CLASS_ALU64 | alu::OR | SRC_K, dst, R0, 0, imm as i64)
}

/// `asm.RSh.Imm`
pub fn rsh_imm(dst: Reg, imm: i32) -> Insn {
    Insn::new(CLASS_ALU64 | alu::RSH | SRC_K, dst, R0, 0, imm as i64)
}

/// `asm.HostTo(asm.BE, dst, size)`: the classic `BPF_ALU | BPF_END | BPF_TO_BE`, which also runs
/// before BPF ISA v4 (unlike the unconditional `BSwap` of class `BPF_ALU64`).
pub fn host_to_be(dst: Reg, size: Size) -> Insn {
    Insn::new(CLASS_ALU | alu::END | SRC_X, dst, R0, 0, size.width())
}

/// `asm.BSwap(dst, size)` (ISA v4); only so tests can assert it is not used.
pub fn bswap(dst: Reg, size: Size) -> Insn {
    Insn::new(CLASS_ALU64 | alu::END | SRC_K, dst, R0, 0, size.width())
}

/// `asm.BuiltinFunc.Call()`
pub fn call(helper: i32) -> Insn {
    Insn::new(CLASS_JMP | jmp::CALL, R0, R0, 0, helper as i64)
}

/// `asm.Return()`
pub fn ret() -> Insn {
    Insn::new(CLASS_JMP | jmp::EXIT, R0, R0, 0, 0)
}

/// `asm.JEq.Imm(dst, imm, label)`
pub fn jeq_imm(dst: Reg, imm: i32, label: &str) -> Insn {
    Insn::new(CLASS_JMP | jmp::JEQ | SRC_K, dst, R0, -1, imm as i64).with_reference(label)
}

/// `asm.JNE.Imm(dst, imm, label)`
pub fn jne_imm(dst: Reg, imm: i32, label: &str) -> Insn {
    Insn::new(CLASS_JMP | jmp::JNE | SRC_K, dst, R0, -1, imm as i64).with_reference(label)
}

/// `asm.JEq.Reg(dst, src, label)`
pub fn jeq_reg(dst: Reg, src: Reg, label: &str) -> Insn {
    Insn::new(CLASS_JMP | jmp::JEQ | SRC_X, dst, src, -1, 0).with_reference(label)
}

/// `asm.JNE.Reg(dst, src, label)`
pub fn jne_reg(dst: Reg, src: Reg, label: &str) -> Insn {
    Insn::new(CLASS_JMP | jmp::JNE | SRC_X, dst, src, -1, 0).with_reference(label)
}

/// `asm.Ja.Label(label)`
pub fn ja(label: &str) -> Insn {
    Insn::new(CLASS_JMP | jmp::JA, R0, R0, -1, 0).with_reference(label)
}

/// `asm.LoadMapPtr(dst, fd)`: `lddw dst, map_fd` with `BPF_PSEUDO_MAP_FD`.
pub fn load_map_ptr(dst: Reg, fd: i32) -> Insn {
    Insn::new(CLASS_LD | MODE_IMM | Size::DWord.bits(), dst, Reg(PSEUDO_MAP_FD), 0, fd as u32 as i64)
}

/// `asm.LoadImm(dst, imm, asm.DWord)`: a plain `lddw dst, imm64`.
pub fn load_imm64(dst: Reg, imm: i64) -> Insn {
    Insn::new(CLASS_LD | MODE_IMM | Size::DWord.bits(), dst, R0, 0, imm)
}

/// `asm.LoadMem(dst, src, off, size)`
pub fn load_mem(dst: Reg, src: Reg, off: i16, size: Size) -> Insn {
    Insn::new(CLASS_LDX | MODE_MEM | size.bits(), dst, src, off, 0)
}

/// `asm.StoreMem(dst, off, src, size)`
pub fn store_mem(dst: Reg, off: i16, src: Reg, size: Size) -> Insn {
    Insn::new(CLASS_STX | MODE_MEM | size.bits(), dst, src, off, 0)
}

/// `asm.StoreImm(dst, off, imm, size)`
pub fn store_imm(dst: Reg, off: i16, imm: i64, size: Size) -> Insn {
    Insn::new(CLASS_ST | MODE_MEM | size.bits(), dst, R0, off, imm)
}

/// Byte order of the encoded program (cilium `binary.ByteOrder` argument of `Marshal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

/// cilium `Instructions.Marshal`: resolve jump references against symbols and encode.
pub fn marshal(insns: &[Insn], order: ByteOrder) -> Result<Vec<u8>, String> {
    let mut offsets = Vec::with_capacity(insns.len());
    let mut symbols: Vec<(&str, usize)> = Vec::new();
    let mut slot = 0usize;
    for insn in insns {
        offsets.push(slot);
        if let Some(sym) = insn.symbol.as_deref() {
            if symbols.iter().any(|(s, _)| *s == sym) {
                return Err(format!("duplicate symbol {sym}"));
            }
            symbols.push((sym, slot));
        }
        slot += insn.slots();
    }
    let mut out = Vec::with_capacity(slot * 8);
    for (index, insn) in insns.iter().enumerate() {
        let mut off = insn.off;
        if let Some(label) = insn.reference.as_deref() {
            let target = symbols
                .iter()
                .find(|(s, _)| *s == label)
                .map(|(_, t)| *t)
                .ok_or_else(|| format!("instruction {index}: reference to missing symbol \"{label}\""))?;
            let delta = target as i64 - (offsets[index] as i64 + 1);
            off = i16::try_from(delta).map_err(|_| format!("instruction {index}: jump to {label} out of range"))?;
        }
        if insn.dst.0 > 10 || insn.src.0 > 10 {
            return Err(format!("instruction {index}: invalid register"));
        }
        let regs = match order {
            ByteOrder::Little => (insn.src.0 << 4) | insn.dst.0,
            ByteOrder::Big => (insn.dst.0 << 4) | insn.src.0,
        };
        let push16 = |v: i16, out: &mut Vec<u8>| match order {
            ByteOrder::Little => out.extend_from_slice(&v.to_le_bytes()),
            ByteOrder::Big => out.extend_from_slice(&v.to_be_bytes()),
        };
        let push32 = |v: i32, out: &mut Vec<u8>| match order {
            ByteOrder::Little => out.extend_from_slice(&v.to_le_bytes()),
            ByteOrder::Big => out.extend_from_slice(&v.to_be_bytes()),
        };
        if insn.slots() == 2 {
            out.extend_from_slice(&[insn.op, regs]);
            push16(off, &mut out);
            push32(insn.constant as u64 as u32 as i32, &mut out);
            out.extend_from_slice(&[0, 0, 0, 0]);
            push32((insn.constant as u64 >> 32) as u32 as i32, &mut out);
        } else {
            let imm = i32::try_from(insn.constant)
                .or_else(|_| u32::try_from(insn.constant).map(|v| v as i32))
                .map_err(|_| format!("instruction {index}: constant {} does not fit 32 bits", insn.constant))?;
            out.extend_from_slice(&[insn.op, regs]);
            push16(off, &mut out);
            push32(imm, &mut out);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_resolve_to_slot_offsets_across_lddw() {
        let prog = vec![jeq_imm(R0, 0, "out"), load_map_ptr(R1, 7), mov_imm(R0, 1).with_symbol("out"), ret()];
        let bytes = marshal(&prog, ByteOrder::Little).unwrap();
        assert_eq!(bytes.len(), 5 * 8);
        // jeq r0, 0, +2 (skips both lddw slots)
        assert_eq!(&bytes[0..8], &[0x15, 0x00, 0x02, 0x00, 0, 0, 0, 0]);
        // lddw r1, map_fd 7
        assert_eq!(&bytes[8..24], &[0x18, 0x11, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&bytes[24..32], &[0xb7, 0x00, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&bytes[32..40], &[0x95, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn big_endian_swaps_register_nibbles_and_fields() {
        let bytes = marshal(&[store_mem(RFP, -8, R0, Size::DWord)], ByteOrder::Big).unwrap();
        assert_eq!(bytes, [0x7b, 0xa0, 0xff, 0xf8, 0, 0, 0, 0]);
        let bytes = marshal(&[store_mem(RFP, -8, R0, Size::DWord)], ByteOrder::Little).unwrap();
        assert_eq!(bytes, [0x7b, 0x0a, 0xf8, 0xff, 0, 0, 0, 0]);
    }

    #[test]
    fn missing_and_duplicate_symbols_fail() {
        assert!(marshal(&[ja("nowhere")], ByteOrder::Little).unwrap_err().contains("missing symbol"));
        let dup = [mov_imm(R0, 0).with_symbol("a"), mov_imm(R0, 0).with_symbol("a")];
        assert!(marshal(&dup, ByteOrder::Little).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn opcode_classification() {
        assert_eq!(call(helper::GET_SOCKET_COOKIE).builtin(), Some(helper::GET_SOCKET_COOKIE));
        assert_eq!(jne_imm(R0, 4, "x").jump_op(), Some(jmp::JNE));
        assert_eq!(call(1).jump_op(), None);
        assert_eq!(mov_reg(R6, R1).alu_op(), Some(alu::MOV));
        assert!(load_map_ptr(R1, 3).is_load_map_ptr());
        assert_ne!(host_to_be(R0, Size::Word).op, bswap(R0, Size::Word).op);
        assert_eq!(host_to_be(R0, Size::Word).op, 0xdc);
    }
}
