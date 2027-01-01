//! `cargo xtask stackcheck OBJECT [PROGRAM...]` (was native/kited/tools/stackcheck.py):
//! uninitialised-stack check for kited's eBPF object, no kernel needed.
//!
//! Linux before 6.3 rejects any read of a stack byte that was not written first ("invalid read
//! from stack off -N+0 size M"), even for privileged loaders. This walks every program of the
//! object (section "classifier", one symbol per program) with a forward "must be written"
//! analysis over all paths: a byte counts as written at an instruction only when it is written on
//! EVERY path that reaches it. It is stricter than the verifier (no path pruning on register
//! values), so a clean result means the verifier cannot hit that error either; a finding may in
//! rare cases be a path the verifier proves dead.
//!
//! Tracked: stack pointers (r10 + const, also through spills), constants, stores (ST/STX), loads
//! (LDX), and the helpers that read or write stack memory: map lookups/updates (key), the socket
//! lookups (tuple), bpf_skb_load_bytes (writes len bytes), bpf_skb_store_bytes (reads len bytes),
//! bpf_getsockopt (writes optlen bytes of optval: the self-bypass SO_MARK probe).
//! A BPF-to-BPF call (memset/memcpy pulled in from .text) is reported too: the programs are meant
//! to be fully inline.
//!
//! Exit 1 when a program reads unwritten stack bytes. The analysis, its visiting order and its
//! messages are the Python tool's, line for line.
//!
//! `cargo xtask stackcheck --functions OBJECT...` (kite CI, no Python original): the ebpf-progs
//! objects (sing-ebpf's C programs ported to aya-ebpf) keep subprograms in `.text` and call them,
//! so every FUNC symbol of every executable section is checked on its own frame. A BPF-to-BPF call
//! (or kfunc) is not a finding there: the callee may write through any stack pointer it gets, so
//! every byte from the lowest such pointer up to the frame top counts as written after the call;
//! likewise a helper outside the table above, or one whose size is not a constant, that gets a
//! stack pointer. Reads the callee makes through those pointers are not followed. Weaker than the
//! inline mode, never stricter: a finding is a read of this frame's bytes no path wrote.
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Val {
    Fp(i64),
    Const(i64),
}

type Reg = Option<Val>;

#[derive(Clone, Copy)]
enum Size {
    Fixed(i64),
    Reg(usize),
}

/// helper id -> (pointer reg, size, writes)
fn helper(id: i32) -> &'static [(usize, Size, bool)] {
    use Size::*;
    match id {
        1 => &[(2, Fixed(4), false)],                       // map_lookup_elem: key
        2 => &[(2, Fixed(4), false), (3, Fixed(4), false)], // map_update_elem
        3 => &[(2, Fixed(4), false)],                       // map_delete_elem
        9 => &[(3, Reg(4), false)],                         // skb_store_bytes(skb, off, from, len, flags)
        26 => &[(3, Reg(4), true)],                         // skb_load_bytes(skb, off, to, len)
        57 => &[(4, Reg(5), true)],                         // getsockopt(ctx, level, name, optval, len)
        84 | 85 | 99 => &[(2, Reg(3), false)],              // sk_lookup_tcp / _udp, skc_lookup_tcp
        _ => &[],
    }
}

#[derive(Clone, PartialEq, Eq)]
struct State {
    regs: [Reg; 11],
    written: BTreeSet<i64>,
    spills: BTreeMap<i64, Val>,
}

#[derive(Clone, Copy)]
pub struct Insn {
    op: u8,
    dst: usize,
    src: usize,
    off: i16,
    imm: i32,
}

fn u16le(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32le(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
fn u64le(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// The programs (FUNC symbols in section "classifier") of a 64-bit little-endian ELF object.
pub fn elf_programs(d: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let p = elf_functions_in(d, &|name, _| name == "classifier", false)?;
    if p.is_empty() {
        return Err("no classifier section".into());
    }
    Ok(p)
}

/// Every FUNC symbol of every executable section (SHF_EXECINSTR, `.text` included), named
/// `section:symbol` (the --functions mode).
pub fn elf_functions(d: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    elf_functions_in(d, &|_, flags| flags & SHF_EXECINSTR != 0, true)
}

const SHF_EXECINSTR: u64 = 4;

/// The FUNC symbols of the sections `want` (name, flags) accepts, keyed by the symbol name or,
/// with `qualified`, by `section:symbol`.
fn elf_functions_in(
    d: &[u8],
    want: &dyn Fn(&str, u64) -> bool,
    qualified: bool,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if d.len() < 64 || &d[..4] != b"\x7fELF" || d[4] != 2 {
        return Err("64-bit ELF expected".into());
    }
    let shoff = u64le(d, 0x28) as usize;
    let (shentsize, shnum, shstrndx) = (u16le(d, 0x3A) as usize, u16le(d, 0x3C) as usize, u16le(d, 0x3E) as usize);
    struct Sec {
        name: u32,
        ty: u32,
        flags: u64,
        off: usize,
        size: usize,
        link: usize,
    }
    let mut secs = Vec::new();
    for i in 0..shnum {
        let b = shoff + i * shentsize;
        if b + 64 > d.len() {
            return Err("truncated section header table".into());
        }
        secs.push(Sec {
            name: u32le(d, b),
            ty: u32le(d, b + 4),
            flags: u64le(d, b + 8),
            off: u64le(d, b + 0x18) as usize,
            size: u64le(d, b + 0x20) as usize,
            link: u32le(d, b + 0x28) as usize,
        });
    }
    let cstr = |base: usize, o: usize| -> String {
        let s = base + o;
        let e = d[s..].iter().position(|&c| c == 0).map(|p| s + p).unwrap_or(d.len());
        String::from_utf8_lossy(&d[s..e]).into_owned()
    };
    let strtab = secs.get(shstrndx).ok_or("no section name table")?.off;
    let names: Vec<String> = secs.iter().map(|s| cstr(strtab, s.name as usize)).collect();
    let cls: Vec<usize> = (0..secs.len()).filter(|&i| want(&names[i], secs[i].flags)).collect();
    let sym = secs.iter().find(|s| s.ty == 2).ok_or("no symbol table")?;
    let sstr = secs[sym.link].off;
    let mut progs = BTreeMap::new();
    for i in 0..sym.size / 24 {
        let b = sym.off + i * 24;
        let (nm, info, shndx, val, size) =
            (u32le(d, b), d[b + 4], u16le(d, b + 6) as usize, u64le(d, b + 8) as usize, u64le(d, b + 16) as usize);
        if cls.contains(&shndx) && info & 0xF == 2 {
            let o = secs[shndx].off + val;
            if o + size > d.len() {
                return Err("symbol past the end of the object".into());
            }
            let sym_name = cstr(sstr, nm as usize);
            let key = if qualified { format!("{}:{sym_name}", names[shndx]) } else { sym_name };
            progs.insert(key, d[o..o + size].to_vec());
        }
    }
    Ok(progs)
}

pub fn decode(code: &[u8]) -> Vec<Insn> {
    code.chunks_exact(8)
        .map(|c| Insn {
            op: c[0],
            dst: (c[1] & 0xF) as usize,
            src: (c[1] >> 4) as usize,
            off: i16::from_le_bytes([c[2], c[3]]),
            imm: i32::from_le_bytes([c[4], c[5], c[6], c[7]]),
        })
        .collect()
}

fn size_of(op: u8) -> i64 {
    match op & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    }
}

/// Reports a read of bytes not written on every path (first finding per instruction wins).
fn need(findings: &mut BTreeMap<usize, String>, pc: usize, written: &BTreeSet<i64>, base: i64, size: i64, what: &str) {
    let miss: Vec<i64> = (0..size).map(|k| base + k).filter(|b| !written.contains(b)).collect();
    if let (Some(lo), Some(hi)) = (miss.iter().min(), miss.iter().max()) {
        findings
            .entry(pc)
            .or_insert_with(|| format!("{what}: unwritten stack bytes {lo}..{hi} (read {size} at {base})"));
    }
}

fn join(a: &State, b: &State) -> State {
    let mut regs = a.regs;
    for (r, o) in regs.iter_mut().zip(b.regs.iter()) {
        if *r != *o {
            *r = None;
        }
    }
    State {
        regs,
        written: a.written.intersection(&b.written).copied().collect(),
        spills: a.spills.iter().filter(|(k, v)| b.spills.get(k) == Some(v)).map(|(k, v)| (*k, *v)).collect(),
    }
}

/// Findings (instruction index, text), by instruction.
pub fn analyse(ins: &[Insn]) -> Vec<(usize, String)> {
    analyse_with(ins, false)
}

/// `analyse` for one function of an object with subprograms (the --functions mode, see the
/// module doc): calls and untracked helpers write what their stack pointers can reach.
pub fn analyse_function(ins: &[Insn]) -> Vec<(usize, String)> {
    analyse_with(ins, true)
}

/// The bytes from the lowest stack pointer among r1..r5 up to the frame top, or None.
fn reachable_from_args(regs: &[Reg; 11]) -> Option<i64> {
    regs[1..6]
        .iter()
        .filter_map(|r| match r {
            Some(Val::Fp(k)) if *k < 0 => Some(*k),
            _ => None,
        })
        .min()
}

fn analyse_with(ins: &[Insn], functions: bool) -> Vec<(usize, String)> {
    let n = ins.len();
    let mut regs0: [Reg; 11] = [None; 11];
    regs0[10] = Some(Val::Fp(0));
    let mut states: HashMap<usize, State> = HashMap::new();
    states.insert(0, State { regs: regs0, written: BTreeSet::new(), spills: BTreeMap::new() });
    let mut work = vec![0usize];
    let mut findings: BTreeMap<usize, String> = BTreeMap::new();

    while let Some(pc) = work.pop() {
        if pc >= n {
            continue;
        }
        let State { mut regs, mut written, mut spills } = states[&pc].clone();
        let Insn { op, dst, src, off, imm } = ins[pc];
        let (off, imm64) = (off as i64, imm as i64);
        let cls = op & 7;
        let mut nxt = vec![pc + 1];
        let ptr = |regs: &[Reg; 11], r: usize| match regs[r] {
            Some(Val::Fp(k)) => Some(k),
            _ => None,
        };
        let mark = |written: &mut BTreeSet<i64>, spills: &mut BTreeMap<i64, Val>, base: i64, size: i64| {
            written.extend(base..base + size);
            spills.retain(|&slot, _| !(slot < base + size && slot + 8 > base));
        };
        match cls {
            0 => {
                // LD: lddw (2 slots)
                if op == 0x18 {
                    regs[dst] = if src != 0 { None } else { Some(Val::Const(imm64)) };
                    nxt = vec![pc + 2];
                } else {
                    regs[0] = None; // legacy packet loads
                }
            }
            1 => {
                // LDX
                let size = size_of(op);
                if let Some(b) = ptr(&regs, src) {
                    need(&mut findings, pc, &written, b + off, size, "load");
                    regs[dst] = if size == 8 { spills.get(&(b + off)).copied() } else { None };
                } else {
                    regs[dst] = None;
                }
            }
            2 | 3 => {
                // ST / STX
                let size = size_of(op);
                let b = ptr(&regs, dst);
                if op & 0xE0 == 0xC0 {
                    // atomic: read-modify-write
                    if let Some(b) = b {
                        need(&mut findings, pc, &written, b + off, size, "atomic");
                    }
                } else if let Some(b) = b {
                    mark(&mut written, &mut spills, b + off, size);
                    if cls == 3 && size == 8 {
                        if let Some(v) = regs[src] {
                            spills.insert(b + off, v);
                        }
                    }
                }
            }
            4 | 7 => {
                // ALU / ALU64
                let a = op & 0xF0;
                let srcv = if op & 8 == 0 { Some(Val::Const(imm64)) } else { regs[src] };
                if cls == 4 {
                    regs[dst] = if a == 0xB0 && op & 8 == 0 { Some(Val::Const(imm64 & 0xFFFF_FFFF)) } else { None };
                } else if a == 0xB0 {
                    regs[dst] = srcv; // mov
                } else if let (0x00 | 0x10, Some(d), Some(Val::Const(s))) = (a, regs[dst], srcv) {
                    let k = if a == 0x00 { s } else { s.wrapping_neg() };
                    regs[dst] = Some(match d {
                        Val::Fp(v) => Val::Fp(v.wrapping_add(k)),
                        Val::Const(v) => Val::Const(v.wrapping_add(k)),
                    });
                } else {
                    regs[dst] = None;
                }
            }
            5 | 6 => {
                // JMP / JMP32
                let a = op & 0xF0;
                if a == 0x90 {
                    nxt.clear(); // exit
                } else if a == 0x80 && functions && (src != 0 || helper(imm).is_empty()) {
                    // subprogram, kfunc or untracked helper: it may write all it can reach
                    if let Some(lo) = reachable_from_args(&regs) {
                        mark(&mut written, &mut spills, lo, -lo);
                    }
                    regs[..6].fill(None);
                } else if a == 0x80 && src == 1 {
                    findings
                        .entry(pc)
                        .or_insert_with(|| "BPF-to-BPF call (kited's programs are meant to be fully inline)".into());
                    regs[..6].fill(None);
                } else if a == 0x80 {
                    for &(r, sz, writes) in helper(imm) {
                        let Some(b) = ptr(&regs, r) else { continue };
                        let sz = match sz {
                            Size::Fixed(s) => s,
                            Size::Reg(sr) => match regs[sr] {
                                Some(Val::Const(s)) => s,
                                _ if functions => {
                                    // unknown length: a write may reach the frame top, a read is not followed
                                    if writes {
                                        mark(&mut written, &mut spills, b, -b);
                                    }
                                    continue;
                                }
                                _ => {
                                    findings.entry(pc).or_insert_with(|| format!("helper {imm}: size not constant"));
                                    continue;
                                }
                            },
                        };
                        if writes {
                            mark(&mut written, &mut spills, b, sz);
                        } else {
                            need(&mut findings, pc, &written, b, sz, &format!("helper {imm} arg r{r}"));
                        }
                    }
                    regs[..6].fill(None);
                } else if a == 0x00 && cls == 5 {
                    nxt = vec![(pc as i64 + 1 + off) as usize]; // ja
                } else {
                    nxt = vec![pc + 1, (pc as i64 + 1 + off) as usize];
                }
            }
            _ => unreachable!(),
        }
        let st = State { regs, written, spills };
        for t in nxt {
            if t >= n {
                continue;
            }
            match states.get(&t) {
                Some(old) => {
                    let j = join(old, &st);
                    if j == *old {
                        continue;
                    }
                    states.insert(t, j);
                }
                None => {
                    states.insert(t, st.clone());
                }
            }
            work.push(t);
        }
    }
    findings.into_iter().collect()
}

pub fn main(args: &[String]) -> i32 {
    if args.first().map(String::as_str) == Some("--functions") {
        return main_functions(&args[1..]);
    }
    let Some(obj) = args.first() else {
        eprintln!("usage: cargo xtask stackcheck OBJECT [PROGRAM...] | --functions OBJECT...");
        return 2;
    };
    let data = match std::fs::read(obj) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{obj}: {e}");
            return 1;
        }
    };
    let progs = match elf_programs(&data) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{obj}: {e}");
            return 1;
        }
    };
    let want: Vec<String> = if args.len() > 1 { args[1..].to_vec() } else { progs.keys().cloned().collect() };
    let mut bad = false;
    for name in &want {
        let Some(code) = progs.get(name) else {
            eprintln!("{obj}: no program {name}");
            return 1;
        };
        let f = analyse(&decode(code));
        println!("{} {name} ({} insns)", if f.is_empty() { "ok  " } else { "FAIL" }, code.len() / 8);
        for (pc, t) in &f {
            println!("       insn {pc}: {t}");
        }
        bad |= !f.is_empty();
    }
    i32::from(bad)
}

/// `--functions OBJECT...`: every function of every object; exit 1 on a finding, an unreadable
/// object or an object with no function at all.
fn main_functions(objs: &[String]) -> i32 {
    if objs.is_empty() {
        eprintln!("usage: cargo xtask stackcheck --functions OBJECT...");
        return 2;
    }
    let mut bad = false;
    for obj in objs {
        let funcs = match std::fs::read(obj).map_err(|e| e.to_string()).and_then(|d| elf_functions(&d)) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("{obj}: {e}");
                bad = true;
                continue;
            }
        };
        if funcs.is_empty() {
            eprintln!("{obj}: no function in an executable section");
            bad = true;
        }
        for (name, code) in &funcs {
            let f = analyse_function(&decode(code));
            println!("{} {obj} {name} ({} insns)", if f.is_empty() { "ok  " } else { "FAIL" }, code.len() / 8);
            for (pc, t) in &f {
                println!("       insn {pc}: {t}");
            }
            bad |= !f.is_empty();
        }
    }
    i32::from(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(op: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
        let mut b = [op, dst | (src << 4), 0, 0, 0, 0, 0, 0];
        b[2..4].copy_from_slice(&off.to_le_bytes());
        b[4..].copy_from_slice(&imm.to_le_bytes());
        b
    }
    fn prog(v: &[[u8; 8]]) -> Vec<Insn> {
        decode(&v.concat())
    }
    const EXIT: [u8; 8] = [0x95, 0, 0, 0, 0, 0, 0, 0];

    // the self-bypass / process-tracker programs core-ebpf-selfbypass loads (core-ebpf-asm's
    // golden images, asm/tests/golden/selfbypass_programs.txt; sing-ebpf c897f17c110c
    // internal/core/self_bypass.go, process_tracker.go): no register past r10 (LLVM's r11 never
    // reaches them, but the images are checked like the objects) and no read of unwritten stack.
    // Moved here unchanged from the retired r9 kited library (native/core-ebpf/src/stackcheck.rs,
    // r30; native/concordd/tests/MIGRATION.md).
    #[test]
    fn selfbypass_golden_images_have_no_r11_and_no_reads_of_unwritten_stack() {
        let golden = include_str!("../../native/core-ebpf/asm/tests/golden/selfbypass_programs.txt");
        let mut n = 0;
        for line in golden.lines().filter(|l| !l.is_empty()) {
            let (name, hex) = line.split_once(' ').expect("name hex");
            assert!(hex.len() % 16 == 0 && !hex.is_empty(), "{name}: not whole instructions");
            let bytes: Vec<u8> =
                (0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect();
            let ins = decode(&bytes);
            for (pc, x) in ins.iter().enumerate() {
                assert!(x.dst <= 10 && x.src <= 10, "{name}: insn {pc} uses r11");
            }
            let f = analyse(&ins);
            assert!(f.is_empty(), "{name}: {f:?}");
            n += 1;
        }
        assert_eq!(n, 34, "golden programs");
    }

    #[test]
    fn written_then_read_is_clean() {
        // *(u64 *)(r10 - 8) = 0; r0 = *(u64 *)(r10 - 8); exit
        let p = prog(&[i(0x7a, 10, 0, -8, 0), i(0x79, 0, 10, -8, 0), EXIT]);
        assert!(analyse(&p).is_empty());
    }

    #[test]
    fn read_of_unwritten_bytes_is_reported() {
        // *(u32 *)(r10 - 8) = 0; r0 = *(u64 *)(r10 - 8)
        let p = prog(&[i(0x62, 10, 0, -8, 0), i(0x79, 0, 10, -8, 0), EXIT]);
        assert_eq!(analyse(&p), [(1, "load: unwritten stack bytes -4..-1 (read 8 at -8)".to_string())]);
    }

    #[test]
    fn a_byte_written_on_one_path_only_is_unwritten() {
        // if r1 == 0 goto +1; *(u64 *)(r10 - 8) = 0; r0 = *(u64 *)(r10 - 8)
        let p = prog(&[i(0x15, 1, 0, 1, 0), i(0x7a, 10, 0, -8, 0), i(0x79, 0, 10, -8, 0), EXIT]);
        assert_eq!(analyse(&p), [(2, "load: unwritten stack bytes -8..-1 (read 8 at -8)".to_string())]);
    }

    #[test]
    fn helpers_through_a_derived_stack_pointer() {
        // r2 = r10; r2 += -16; r4 = 8; r3 = r2; skb_load_bytes writes [-16, -8): then a map lookup
        // with key r2 reads 4 bytes there (fine) and sk_lookup_tcp with r3 = 16 reads too much
        let p = prog(&[
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -16),
            i(0xb7, 4, 0, 0, 8),
            i(0xbf, 3, 2, 0, 0),
            i(0x85, 0, 0, 0, 26),
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -16),
            i(0x85, 0, 0, 0, 1),
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -16),
            i(0xb7, 3, 0, 0, 16),
            i(0x85, 0, 0, 0, 84),
            EXIT,
        ]);
        assert_eq!(analyse(&p), [(11, "helper 84 arg r2: unwritten stack bytes -8..-1 (read 16 at -16)".to_string())]);
    }

    // kite (no Python original): bpf_getsockopt writes optlen bytes of optval, which the
    // self-bypass SO_MARK probe reads back (selfbypass cgroup_mark_probe, sing-ebpf c897f17c110c
    // internal/core/cgroup_mark_probe.go:22-110)
    #[test]
    fn getsockopt_writes_its_optval() {
        // r4 = r10; r4 += -4; r5 = 4; call getsockopt; r0 = *(u32 *)(r10 - 4)
        let p = prog(&[
            i(0xbf, 4, 10, 0, 0),
            i(0x07, 4, 0, 0, -4),
            i(0xb7, 5, 0, 0, 4),
            i(0x85, 0, 0, 0, 57),
            i(0x61, 0, 10, -4, 0),
            EXIT,
        ]);
        assert!(analyse(&p).is_empty());
        // optlen 2: the upper two bytes stay unwritten
        let q = prog(&[
            i(0xbf, 4, 10, 0, 0),
            i(0x07, 4, 0, 0, -4),
            i(0xb7, 5, 0, 0, 2),
            i(0x85, 0, 0, 0, 57),
            i(0x61, 0, 10, -4, 0),
            EXIT,
        ]);
        assert_eq!(analyse(&q), [(4, "load: unwritten stack bytes -2..-1 (read 4 at -4)".to_string())]);
    }

    #[test]
    fn bpf_to_bpf_calls_and_unknown_sizes() {
        let p = prog(&[i(0x85, 0, 1, 0, 3), i(0xbf, 3, 10, 0, 0), i(0x07, 3, 0, 0, -8), i(0x85, 0, 0, 0, 9), EXIT]);
        let f = analyse(&p);
        assert_eq!(f[0].1, "BPF-to-BPF call (kited's programs are meant to be fully inline)");
        assert_eq!(f[1], (3, "helper 9: size not constant".to_string()));
    }

    #[test]
    fn spilled_stack_pointer_is_followed() {
        // r1 = r10; r1 += -8; *(u64 *)(r10 - 16) = r1 (spill); r2 = *(u64 *)(r10 - 16);
        // r0 = *(u8 *)(r2 + 0) -> reads -8 unwritten
        let p = prog(&[
            i(0xbf, 1, 10, 0, 0),
            i(0x07, 1, 0, 0, -8),
            i(0x7b, 10, 1, -16, 0),
            i(0x79, 2, 10, -16, 0),
            i(0x71, 0, 2, 0, 0),
            EXIT,
        ]);
        assert_eq!(analyse(&p), [(4, "load: unwritten stack bytes -8..-8 (read 1 at -8)".to_string())]);
    }

    /// A minimal 64-bit LE relocatable ELF: sections (name, flags, code) and FUNC symbols
    /// (name, section index, offset, size); section 0 is the null section.
    fn elf(secs: &[(&str, u64, Vec<u8>)], syms: &[(&str, u16, u64, u64)]) -> Vec<u8> {
        let mut shstr = vec![0u8];
        let mut strtab = vec![0u8];
        fn name_of(t: &mut Vec<u8>, n: &str) -> u32 {
            let o = t.len() as u32;
            t.extend_from_slice(n.as_bytes());
            t.push(0);
            o
        }
        let mut body = vec![0u8; 64];
        // (name, type, flags, off, size, link)
        let mut hdrs: Vec<(u32, u32, u64, u64, u64, u32)> = vec![(0, 0, 0, 0, 0, 0)];
        for (n, flags, code) in secs {
            let nm = name_of(&mut shstr, n);
            hdrs.push((nm, 1, *flags, body.len() as u64, code.len() as u64, 0));
            body.extend_from_slice(code);
        }
        let mut symtab = vec![0u8; 24];
        for (n, shndx, val, size) in syms {
            let nm = name_of(&mut strtab, n);
            let mut e = Vec::new();
            e.extend_from_slice(&nm.to_le_bytes());
            e.push(0x12); // GLOBAL FUNC
            e.push(0);
            e.extend_from_slice(&shndx.to_le_bytes());
            e.extend_from_slice(&val.to_le_bytes());
            e.extend_from_slice(&size.to_le_bytes());
            symtab.extend_from_slice(&e);
        }
        let strtab_idx = hdrs.len() as u32 + 1;
        let nm = name_of(&mut shstr, ".symtab");
        hdrs.push((nm, 2, 0, body.len() as u64, symtab.len() as u64, strtab_idx));
        body.extend_from_slice(&symtab);
        let nm = name_of(&mut shstr, ".strtab");
        hdrs.push((nm, 3, 0, body.len() as u64, strtab.len() as u64, 0));
        body.extend_from_slice(&strtab);
        let nm = name_of(&mut shstr, ".shstrtab");
        let shstrndx = hdrs.len() as u16;
        hdrs.push((nm, 3, 0, body.len() as u64, shstr.len() as u64, 0));
        body.extend_from_slice(&shstr);
        let shoff = body.len() as u64;
        for (nm, ty, flags, off, size, link) in &hdrs {
            let mut h = vec![0u8; 64];
            h[0..4].copy_from_slice(&nm.to_le_bytes());
            h[4..8].copy_from_slice(&ty.to_le_bytes());
            h[8..16].copy_from_slice(&flags.to_le_bytes());
            h[0x18..0x20].copy_from_slice(&off.to_le_bytes());
            h[0x20..0x28].copy_from_slice(&size.to_le_bytes());
            h[0x28..0x2C].copy_from_slice(&link.to_le_bytes());
            body.extend_from_slice(&h);
        }
        body[..4].copy_from_slice(b"\x7fELF");
        body[4] = 2;
        body[5] = 1;
        body[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        body[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        body[0x3C..0x3E].copy_from_slice(&(hdrs.len() as u16).to_le_bytes());
        body[0x3E..0x40].copy_from_slice(&shstrndx.to_le_bytes());
        body
    }

    // kite CI (no Python original): elf_functions takes every executable section, .text included,
    // and names each function section:symbol; elf_programs still takes only "classifier"
    #[test]
    fn elf_functions_cover_every_executable_section() {
        let code = [i(0xb7, 0, 0, 0, 0), EXIT].concat();
        let d = elf(
            &[
                (".text", SHF_EXECINSTR, code.clone()),
                ("classifier/egress", SHF_EXECINSTR, code.clone()),
                ("license", 0, b"GPL\0".to_vec()),
                ("classifier", SHF_EXECINSTR, code.clone()),
            ],
            &[("sub", 1, 0, 16), ("egress", 2, 0, 16), ("lic", 3, 0, 4), ("main", 4, 0, 16)],
        );
        let f = elf_functions(&d).unwrap();
        let keys: Vec<&str> = f.keys().map(String::as_str).collect();
        assert_eq!(keys, [".text:sub", "classifier/egress:egress", "classifier:main"]);
        assert_eq!(f[".text:sub"], code);
        let p = elf_programs(&d).unwrap();
        assert_eq!(p.keys().collect::<Vec<_>>(), ["main"]);
        assert_eq!(elf_functions(b"not an elf").unwrap_err(), "64-bit ELF expected");
    }

    // kite CI: in the --functions mode a BPF-to-BPF call with a stack pointer argument writes
    // everything from that pointer up to the frame top; the inline mode reports the call and
    // the read
    #[test]
    fn functions_mode_calls_write_through_stack_pointers() {
        // r1 = r10; r1 += -16; call +3 (subprogram); r0 = *(u64 *)(r10 - 8); exit
        let p = prog(&[i(0xbf, 1, 10, 0, 0), i(0x07, 1, 0, 0, -16), i(0x85, 0, 1, 0, 3), i(0x79, 0, 10, -8, 0), EXIT]);
        assert!(analyse_function(&p).is_empty());
        let f = analyse(&p);
        assert_eq!(f[0].0, 2);
        assert_eq!(f[1], (3, "load: unwritten stack bytes -8..-1 (read 8 at -8)".to_string()));
        // a call without a stack pointer argument writes nothing on this frame
        let q = prog(&[i(0xb7, 1, 0, 0, 0), i(0x85, 0, 1, 0, 3), i(0x79, 0, 10, -8, 0), EXIT]);
        assert_eq!(analyse_function(&q), [(2, "load: unwritten stack bytes -8..-1 (read 8 at -8)".to_string())]);
    }

    // kite CI: an untracked helper or a non-constant size is not a finding in the --functions
    // mode; a write of unknown length reaches the frame top, a read of unknown length is skipped
    #[test]
    fn functions_mode_untracked_helpers_and_unknown_sizes() {
        // r1 = r10; r1 += -8; call 16 (get_current_comm, untracked); r0 = *(u64 *)(r10 - 8)
        let p = prog(&[i(0xbf, 1, 10, 0, 0), i(0x07, 1, 0, 0, -8), i(0x85, 0, 0, 0, 16), i(0x79, 0, 10, -8, 0), EXIT]);
        assert!(analyse_function(&p).is_empty());
        assert_eq!(analyse(&p), [(3, "load: unwritten stack bytes -8..-1 (read 8 at -8)".to_string())]);
        // skb_load_bytes(r3 = fp-16, r4 unknown) then a load at -16: written in --functions
        let q =
            prog(&[i(0xbf, 3, 10, 0, 0), i(0x07, 3, 0, 0, -16), i(0x85, 0, 0, 0, 26), i(0x79, 0, 10, -16, 0), EXIT]);
        assert!(analyse_function(&q).is_empty());
        assert_eq!(analyse(&q)[0], (2, "helper 26: size not constant".to_string()));
        // a real unwritten read is still found
        let r = prog(&[i(0x79, 0, 10, -8, 0), EXIT]);
        assert_eq!(analyse_function(&r), [(0, "load: unwritten stack bytes -8..-1 (read 8 at -8)".to_string())]);
    }

    // kite CI: --functions fails on an unreadable object and needs at least one object
    #[test]
    fn main_functions_errors() {
        assert_eq!(main(&["--functions".to_string()]), 2);
        assert_eq!(main(&["--functions".to_string(), "/nonexistent/x.o".to_string()]), 1);
        let dir = std::env::temp_dir().join(format!("kite-stackcheck-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok.o");
        std::fs::write(&ok, elf(&[(".text", SHF_EXECINSTR, [i(0xb7, 0, 0, 0, 0), EXIT].concat())], &[("f", 1, 0, 16)]))
            .unwrap();
        assert_eq!(main(&["--functions".to_string(), ok.display().to_string()]), 0);
        let bad = dir.join("bad.o");
        std::fs::write(
            &bad,
            elf(&[(".text", SHF_EXECINSTR, [i(0x79, 0, 10, -8, 0), EXIT].concat())], &[("f", 1, 0, 16)]),
        )
        .unwrap();
        assert_eq!(main(&["--functions".to_string(), bad.display().to_string()]), 1);
        let empty = dir.join("empty.o");
        std::fs::write(&empty, elf(&[("license", 0, b"GPL\0".to_vec())], &[])).unwrap();
        assert_eq!(main(&["--functions".to_string(), empty.display().to_string()]), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
