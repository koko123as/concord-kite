#!/usr/bin/env python3
"""Uninitialised-stack check for kited's eBPF object (no kernel needed).

Linux before 6.3 rejects any read of a stack byte that was not written first ("invalid read from
stack off -N+0 size M"), even for privileged loaders. This walks every program of the object
(section "classifier", one symbol per program) with a forward "must be written" analysis over
all paths: a byte counts as written at an instruction only when it is written on EVERY path that
reaches it. It is stricter than the verifier (no path pruning on register values), so a clean
result means the verifier cannot hit that error either; a finding may in rare cases be a path the
verifier proves dead.

Tracked: stack pointers (r10 + const, also through spills), constants, stores (ST/STX), loads
(LDX), and the helpers that read or write stack memory: map lookups/updates (key), the socket
lookups (tuple), bpf_skb_load_bytes (writes len bytes), bpf_skb_store_bytes (reads len bytes).
A BPF-to-BPF call (memset/memcpy pulled in from .text) is reported too: the programs are meant
to be fully inline.

Usage: stackcheck.py OBJECT [PROGRAM...]   exit 1 when a program reads unwritten stack bytes.
"""
import struct
import sys

# helper id -> list of (pointer reg, size reg or fixed size, 'r'|'w')
HELPERS = {
    1: [(2, 4, "r")],              # map_lookup_elem: key (at least 4 bytes; see note)
    2: [(2, 4, "r"), (3, 4, "r")],  # map_update_elem
    3: [(2, 4, "r")],              # map_delete_elem
    9: [(3, "r4", "r")],           # skb_store_bytes(skb, off, from, len, flags)
    26: [(3, "r4", "w")],          # skb_load_bytes(skb, off, to, len)
    84: [(2, "r3", "r")],          # sk_lookup_tcp(ctx, tuple, size, netns, flags)
    85: [(2, "r3", "r")],          # sk_lookup_udp
    99: [(2, "r3", "r")],          # skc_lookup_tcp
}


def elf_programs(path):
    d = open(path, "rb").read()
    assert d[:4] == b"\x7fELF" and d[4] == 2, "64-bit ELF expected"
    shoff, = struct.unpack_from("<Q", d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    secs = []
    for i in range(shnum):
        name, typ, _fl, _addr, off, size, link, _info, _al, entsize = struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize)
        secs.append(dict(name=name, type=typ, off=off, size=size, link=link, entsize=entsize))
    strtab = secs[shstrndx]

    def sname(s, o):
        e = d.index(b"\0", s["off"] + o)
        return d[s["off"] + o:e].decode()

    for s in secs:
        s["n"] = sname(strtab, s["name"])
    cls = [i for i, s in enumerate(secs) if s["n"] == "classifier"][0]
    sym = [s for s in secs if s["type"] == 2][0]
    sstr = secs[sym["link"]]
    progs = {}
    for i in range(sym["size"] // 24):
        nm, info, _o, shndx, val, size = struct.unpack_from("<IBBHQQ", d, sym["off"] + i * 24)
        if shndx == cls and (info & 0xF) == 2:
            progs[sname(sstr, nm)] = d[secs[cls]["off"] + val: secs[cls]["off"] + val + size]
    return progs


def decode(code):
    ins = []
    for i in range(0, len(code), 8):
        op, regs, off, imm = struct.unpack_from("<BBhi", code, i)
        ins.append((op, regs & 0xF, regs >> 4, off, imm))
    return ins


SIZES = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}


def analyse(ins):
    """Returns findings [(insn, text)]."""
    n = len(ins)
    # state: (regs tuple, frozenset written stack offsets, spills dict items)
    UNK = None
    init_regs = [UNK] * 11
    init_regs[10] = ("fp", 0)
    start = (tuple(init_regs), frozenset(), frozenset())
    states = {0: start}
    work = [0]
    findings = {}

    def join(a, b):
        ra = tuple(x if x == y else UNK for x, y in zip(a[0], b[0]))
        wa = a[1] & b[1]
        sa = frozenset(set(a[2]) & set(b[2]))
        return (ra, wa, sa)

    def push(pc, st):
        if pc >= n:
            return
        if pc in states:
            j = join(states[pc], st)
            if j == states[pc]:
                return
            states[pc] = j
        else:
            states[pc] = st
        work.append(pc)

    while work:
        pc = work.pop()
        regs, written, spills = states[pc]
        regs = list(regs)
        written = set(written)
        spills = dict(spills)
        op, dst, src, off, imm = ins[pc]
        cls = op & 7
        nxt = [pc + 1]

        def ptr(r):
            v = regs[r]
            return v[1] if v and v[0] == "fp" else None

        def need(base, size, what):
            miss = [base + k for k in range(size) if base + k not in written]
            if miss:
                findings.setdefault(pc, f"{what}: unwritten stack bytes {min(miss)}..{max(miss)} (read {size} at {base})")

        def mark(base, size):
            for k in range(size):
                written.add(base + k)
            for slot in list(spills):
                if slot < base + size and slot + 8 > base:
                    del spills[slot]

        if cls == 0:  # LD: lddw (2 slots)
            if op == 0x18:
                regs[dst] = UNK if src else ("const", imm)
                nxt = [pc + 2]
            else:
                regs[0] = UNK  # legacy packet loads
        elif cls == 1:  # LDX
            size = SIZES[op & 0x18]
            b = ptr(src)
            if b is not None:
                need(b + off, size, "load")
                regs[dst] = spills.get(b + off) if size == 8 else UNK
            else:
                regs[dst] = UNK
        elif cls in (2, 3):  # ST / STX
            size = SIZES[op & 0x18]
            b = ptr(dst)
            if (op & 0xE0) == 0xC0:  # atomic: read-modify-write
                if b is not None:
                    need(b + off, size, "atomic")
            elif b is not None:
                mark(b + off, size)
                if cls == 3 and size == 8 and regs[src] is not None:
                    spills[b + off] = regs[src]
        elif cls in (4, 7):  # ALU / ALU64
            a = op & 0xF0
            srcv = ("const", imm) if not op & 8 else regs[src]
            if cls == 4:
                regs[dst] = ("const", imm & 0xFFFFFFFF) if a == 0xB0 and not op & 8 else UNK
            elif a == 0xB0:  # mov
                regs[dst] = srcv
            elif a in (0x00, 0x10) and regs[dst] and srcv and srcv[0] == "const":
                k = srcv[1] if a == 0x00 else -srcv[1]
                regs[dst] = (regs[dst][0], regs[dst][1] + k) if regs[dst][0] in ("fp", "const") else UNK
            else:
                regs[dst] = UNK
        elif cls in (5, 6):  # JMP / JMP32
            a = op & 0xF0
            if a == 0x90:  # exit
                nxt = []
            elif a == 0x80 and src == 1:  # BPF-to-BPF call (e.g. memset/memcpy in .text)
                findings.setdefault(pc, "BPF-to-BPF call (kited's programs are meant to be fully inline)")
                for r in range(6):
                    regs[r] = UNK
            elif a == 0x80:  # call
                for r, sz, mode in HELPERS.get(imm, []):
                    b = ptr(r)
                    if b is None:
                        continue
                    if isinstance(sz, str):
                        v = regs[int(sz[1:])]
                        if not (v and v[0] == "const"):
                            findings.setdefault(pc, f"helper {imm}: size not constant")
                            continue
                        sz = v[1]
                    if mode == "w":
                        mark(b, sz)
                    else:
                        need(b, sz, f"helper {imm} arg r{r}")
                for r in range(6):
                    regs[r] = UNK
            elif a == 0x00 and cls == 5:  # ja
                nxt = [pc + 1 + off]
            else:
                nxt = [pc + 1, pc + 1 + off]
        for t in nxt:
            push(t, (tuple(regs), frozenset(written), frozenset(spills.items())))
    return sorted(findings.items())


def main():
    obj = sys.argv[1]
    progs = elf_programs(obj)
    want = sys.argv[2:] or sorted(progs)
    bad = 0
    for name in want:
        f = analyse(decode(progs[name]))
        print(f"{'FAIL' if f else 'ok  '} {name} ({len(progs[name]) // 8} insns)")
        for pc, t in f:
            print(f"       insn {pc}: {t}")
        bad += bool(f)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
