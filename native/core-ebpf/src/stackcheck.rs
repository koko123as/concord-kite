//! `stackcheck OBJECT [PROGRAM...]` (was native/kited/tools/stackcheck.py):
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
    let p = elf_programs_in(d, &|n| n == "classifier")?;
    if p.is_empty() {
        return Err("no classifier section".into());
    }
    Ok(p)
}

/// The cgroup programs (FUNC symbols in the `cgroup/...` sections: the cgroup plane's sock_addr
/// hooks, one section per attach type) of the object; empty when it has none.
pub fn elf_cgroup_programs(d: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    elf_programs_in(d, &|n| n.starts_with("cgroup/"))
}

/// The FUNC symbols of every section whose name `want` accepts.
fn elf_programs_in(d: &[u8], want: &dyn Fn(&str) -> bool) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if d.len() < 64 || &d[..4] != b"\x7fELF" || d[4] != 2 {
        return Err("64-bit ELF expected".into());
    }
    let shoff = u64le(d, 0x28) as usize;
    let (shentsize, shnum, shstrndx) = (u16le(d, 0x3A) as usize, u16le(d, 0x3C) as usize, u16le(d, 0x3E) as usize);
    struct Sec {
        name: u32,
        ty: u32,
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
    let cls: Vec<usize> = (0..secs.len()).filter(|&i| want(&cstr(strtab, secs[i].name as usize))).collect();
    let sym = secs.iter().find(|s| s.ty == 2).ok_or("no symbol table")?;
    let sstr = secs[sym.link].off;
    let mut progs = BTreeMap::new();
    for i in 0..sym.size / 24 {
        let b = sym.off + i * 24;
        let (nm, info, shndx, val, size) =
            (u32le(d, b), d[b + 4], u16le(d, b + 6) as usize, u64le(d, b + 8) as usize, u64le(d, b + 16) as usize);
        if cls.contains(&shndx) && info & 0xF == 2 {
            let o = secs[shndx].off + val;
            progs.insert(cstr(sstr, nm as usize), d[o..o + size].to_vec());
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
    let Some(obj) = args.first() else {
        eprintln!("usage: stackcheck OBJECT [PROGRAM...]");
        return 2;
    };
    let data = match std::fs::read(obj) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{obj}: {e}");
            return 1;
        }
    };
    let progs = match elf_programs(&data).and_then(|mut p| {
        p.extend(elf_cgroup_programs(&data)?);
        Ok(p)
    }) {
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

#[cfg(test)]
mod tests {
    use super::*;

    // CI's "reads of unwritten stack bytes" check, on the object this crate embeds: Linux < 6.3
    // rejects such reads (r8-fix31: every IPv6 program was rejected on GKI 5.15)
    #[test]
    fn embedded_object_has_no_reads_of_unwritten_stack() {
        let progs = elf_programs(crate::steer::BPF_OBJ).unwrap();
        assert_eq!(progs.len(), core_ebpf_common::ALL_PROGS.len(), "{:?}", progs.keys());
        for (name, code) in &progs {
            let f = analyse(&decode(code));
            assert!(f.is_empty(), "{name}: {f:?}");
        }
    }

    // the cgroup plane's sock_addr hooks (sections cgroup/connect4 ...) get the same check
    #[test]
    fn embedded_cgroup_programs_have_no_reads_of_unwritten_stack() {
        let progs = elf_cgroup_programs(crate::steer::BPF_OBJ).unwrap();
        let names: Vec<&str> = progs.keys().map(String::as_str).collect();
        let mut want = core_ebpf_common::CGROUP_PROGS.to_vec();
        want.sort();
        assert_eq!(names, want);
        for (name, code) in &progs {
            let f = analyse(&decode(code));
            assert!(f.is_empty(), "{name}: {f:?}");
        }
        // the classifier list is unchanged by the cgroup sections
        assert!(elf_programs(crate::steer::BPF_OBJ).unwrap().keys().all(|n| !names.contains(&n.as_str())));
    }

    // the self-bypass / process-tracker programs core-ebpf-selfbypass loads (core-ebpf-asm's
    // golden images, asm/tests/golden/selfbypass_programs.txt; sing-ebpf c897f17c110c
    // internal/core/self_bypass.go, process_tracker.go): no register past r10 (LLVM's r11 never
    // reaches them, but the images are checked like the objects) and no read of unwritten stack
    #[test]
    fn selfbypass_golden_images_have_no_r11_and_no_reads_of_unwritten_stack() {
        let golden = include_str!("../asm/tests/golden/selfbypass_programs.txt");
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
}
