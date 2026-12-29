//! Minimal ELF64 little-endian relocatable-object reader/writer: what the rewrites need from
//! a BPF object (sections, the symbol table, `SHT_REL` relocations), nothing more.
//!
//! cilium/ebpf parses the object into a `CollectionSpec` and edits the spec; aya loads the
//! object file itself, so the same edits are applied to the ELF image instead. Section indices
//! never change: new sections are only appended.

use crate::Error;

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_REL: u32 = 9;
pub const SHF_WRITE: u64 = 1;
pub const SHF_ALLOC: u64 = 2;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STB_GLOBAL: u8 = 1;
const EM_BPF: u16 = 247;
const SYM_SIZE: usize = 24;
const REL_SIZE: usize = 16;
const SHDR_SIZE: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shdr {
    pub name: u32,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub hdr: Shdr,
    /// Contents (empty for `SHT_NOBITS`, whose size stays in `hdr.size`).
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sym {
    pub name: u32,
    pub info: u8,
    pub other: u8,
    pub shndx: u16,
    pub value: u64,
    pub size: u64,
}

impl Sym {
    pub fn kind(&self) -> u8 {
        self.info & 0xf
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rel {
    pub offset: u64,
    pub sym: u32,
    pub kind: u32,
}

#[derive(Clone, Debug)]
pub struct Elf {
    ehdr: [u8; 64],
    pub sections: Vec<Section>,
    shstrndx: usize,
}

fn u16_at(b: &[u8], o: usize) -> Result<u16, Error> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).ok_or(Error::Elf("truncated"))
}
fn u32_at(b: &[u8], o: usize) -> Result<u32, Error> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap())).ok_or(Error::Elf("truncated"))
}
fn u64_at(b: &[u8], o: usize) -> Result<u64, Error> {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap())).ok_or(Error::Elf("truncated"))
}

/// NUL-terminated string at `off` in a string table.
pub fn cstr(table: &[u8], off: usize) -> Result<&str, Error> {
    let s = table.get(off..).ok_or(Error::Elf("string offset out of range"))?;
    let end = s.iter().position(|&c| c == 0).ok_or(Error::Elf("unterminated string"))?;
    std::str::from_utf8(&s[..end]).map_err(|_| Error::Elf("string is not UTF-8"))
}

/// Appends `s` (NUL-terminated) to a string table and returns its offset.
pub fn push_str(table: &mut Vec<u8>, s: &str) -> u32 {
    let off = table.len() as u32;
    table.extend_from_slice(s.as_bytes());
    table.push(0);
    off
}

impl Elf {
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 64 || &b[..4] != b"\x7fELF" {
            return Err(Error::Elf("not an ELF file"));
        }
        if b[4] != 2 || b[5] != 1 {
            return Err(Error::Elf("not ELF64 little-endian (only bpfel objects are supported)"));
        }
        if u16_at(b, 18)? != EM_BPF {
            return Err(Error::Elf("not a BPF object"));
        }
        let shoff = u64_at(b, 40)? as usize;
        let shentsize = u16_at(b, 58)? as usize;
        let shnum = u16_at(b, 60)? as usize;
        let shstrndx = u16_at(b, 62)? as usize;
        if shentsize != SHDR_SIZE || shstrndx >= shnum {
            return Err(Error::Elf("bad section header table"));
        }
        let mut sections = Vec::with_capacity(shnum);
        for i in 0..shnum {
            let o = shoff + i * SHDR_SIZE;
            let hdr = Shdr {
                name: u32_at(b, o)?,
                sh_type: u32_at(b, o + 4)?,
                flags: u64_at(b, o + 8)?,
                addr: u64_at(b, o + 16)?,
                offset: u64_at(b, o + 24)?,
                size: u64_at(b, o + 32)?,
                link: u32_at(b, o + 40)?,
                info: u32_at(b, o + 44)?,
                addralign: u64_at(b, o + 48)?,
                entsize: u64_at(b, o + 56)?,
            };
            let data = if hdr.sh_type == SHT_NOBITS || i == 0 {
                Vec::new()
            } else {
                b.get(hdr.offset as usize..(hdr.offset + hdr.size) as usize)
                    .ok_or(Error::Elf("section out of range"))?
                    .to_vec()
            };
            sections.push(Section { name: String::new(), hdr, data });
        }
        let shstr = sections[shstrndx].data.clone();
        for s in sections.iter_mut().skip(1) {
            s.name = cstr(&shstr, s.hdr.name as usize)?.to_owned();
        }
        let mut ehdr = [0u8; 64];
        ehdr.copy_from_slice(&b[..64]);
        Ok(Self { ehdr, sections, shstrndx })
    }

    pub fn section_index(&self, name: &str) -> Option<usize> {
        self.sections.iter().position(|s| s.name == name)
    }

    pub fn symtab_index(&self) -> Result<usize, Error> {
        self.sections.iter().position(|s| s.hdr.sh_type == SHT_SYMTAB).ok_or(Error::Elf("no symbol table"))
    }

    pub fn symbols(&self) -> Result<Vec<Sym>, Error> {
        let d = &self.sections[self.symtab_index()?].data;
        (0..d.len() / SYM_SIZE)
            .map(|i| {
                let o = i * SYM_SIZE;
                Ok(Sym {
                    name: u32_at(d, o)?,
                    info: d[o + 4],
                    other: d[o + 5],
                    shndx: u16_at(d, o + 6)?,
                    value: u64_at(d, o + 8)?,
                    size: u64_at(d, o + 16)?,
                })
            })
            .collect()
    }

    pub fn set_symbols(&mut self, syms: &[Sym]) -> Result<(), Error> {
        let i = self.symtab_index()?;
        let mut d = Vec::with_capacity(syms.len() * SYM_SIZE);
        for s in syms {
            d.extend_from_slice(&s.name.to_le_bytes());
            d.push(s.info);
            d.push(s.other);
            d.extend_from_slice(&s.shndx.to_le_bytes());
            d.extend_from_slice(&s.value.to_le_bytes());
            d.extend_from_slice(&s.size.to_le_bytes());
        }
        self.sections[i].data = d;
        Ok(())
    }

    /// The symbol string table (`.strtab`, the symbol table's `sh_link`).
    pub fn strtab_index(&self) -> Result<usize, Error> {
        let l = self.sections[self.symtab_index()?].hdr.link as usize;
        if l == 0 || l >= self.sections.len() {
            return Err(Error::Elf("symbol table has no string table"));
        }
        Ok(l)
    }

    pub fn sym_name(&self, s: &Sym) -> Result<&str, Error> {
        cstr(&self.sections[self.strtab_index()?].data, s.name as usize)
    }

    /// Index of the `SHT_REL` section that relocates section `target`.
    pub fn rel_section_for(&self, target: usize) -> Option<usize> {
        self.sections.iter().position(|s| s.hdr.sh_type == SHT_REL && s.hdr.info as usize == target)
    }

    pub fn rels(&self, rel_section: usize) -> Result<Vec<Rel>, Error> {
        let d = &self.sections[rel_section].data;
        (0..d.len() / REL_SIZE)
            .map(|i| {
                let info = u64_at(d, i * REL_SIZE + 8)?;
                Ok(Rel { offset: u64_at(d, i * REL_SIZE)?, sym: (info >> 32) as u32, kind: info as u32 })
            })
            .collect()
    }

    pub fn set_rels(&mut self, rel_section: usize, rels: &[Rel]) {
        let mut d = Vec::with_capacity(rels.len() * REL_SIZE);
        for r in rels {
            d.extend_from_slice(&r.offset.to_le_bytes());
            d.extend_from_slice(&(((r.sym as u64) << 32) | r.kind as u64).to_le_bytes());
        }
        self.sections[rel_section].data = d;
    }

    /// Appends a section and returns its index.
    pub fn add_section(&mut self, name: &str, sh_type: u32, flags: u64, addralign: u64, data: Vec<u8>) -> usize {
        let name_off = push_str(&mut self.sections[self.shstrndx].data, name);
        self.sections.push(Section {
            name: name.to_owned(),
            hdr: Shdr { name: name_off, sh_type, flags, addralign, ..Default::default() },
            data,
        });
        self.sections.len() - 1
    }

    /// Renames section `idx` (the old name string stays in `.shstrtab`, unreferenced).
    pub fn rename_section(&mut self, idx: usize, name: &str) {
        let off = push_str(&mut self.sections[self.shstrndx].data, name);
        self.sections[idx].hdr.name = off;
        self.sections[idx].name = name.to_owned();
    }

    /// Serializes the object: section contents in order (each at its alignment), then the
    /// section header table.
    pub fn write(&self) -> Vec<u8> {
        let mut out = self.ehdr.to_vec();
        let mut hdrs: Vec<Shdr> = Vec::with_capacity(self.sections.len());
        for (i, s) in self.sections.iter().enumerate() {
            let mut h = s.hdr.clone();
            if i == 0 {
                hdrs.push(h);
                continue;
            }
            let align = h.addralign.max(1) as usize;
            while !out.len().is_multiple_of(align) {
                out.push(0);
            }
            h.offset = out.len() as u64;
            if h.sh_type != SHT_NOBITS {
                h.size = s.data.len() as u64;
                out.extend_from_slice(&s.data);
            }
            hdrs.push(h);
        }
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let shoff = out.len() as u64;
        for h in &hdrs {
            out.extend_from_slice(&h.name.to_le_bytes());
            out.extend_from_slice(&h.sh_type.to_le_bytes());
            out.extend_from_slice(&h.flags.to_le_bytes());
            out.extend_from_slice(&h.addr.to_le_bytes());
            out.extend_from_slice(&h.offset.to_le_bytes());
            out.extend_from_slice(&h.size.to_le_bytes());
            out.extend_from_slice(&h.link.to_le_bytes());
            out.extend_from_slice(&h.info.to_le_bytes());
            out.extend_from_slice(&h.addralign.to_le_bytes());
            out.extend_from_slice(&h.entsize.to_le_bytes());
        }
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        out[60..62].copy_from_slice(&(hdrs.len() as u16).to_le_bytes());
        out[62..64].copy_from_slice(&(self.shstrndx as u16).to_le_bytes());
        out
    }
}
