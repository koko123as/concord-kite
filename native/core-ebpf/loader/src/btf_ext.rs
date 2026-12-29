//! `.BTF.ext` func_info / line_info / CO-RE relocation records (kernel
//! `struct btf_ext_header`, libbpf `btf_ext_info_sec`). In an object file each record's
//! `insn_off` is a byte offset into its section; the loader turns it into an instruction index.
//!
//! The only edit is moving records when instructions are inserted into a section, which never
//! changes the blob's size, so it is patched in place.

use crate::{btf::Btf, Error};

const MAGIC: u16 = 0xeb9f;

/// Which record table a record belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    FuncInfo,
    LineInfo,
    CoreRelo,
}

/// One record: where its `insn_off` lives in the blob and its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub table: Table,
    pub pos: usize,
    pub insn_off: u32,
}

fn rd(b: &[u8], o: usize) -> Result<u32, Error> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| Error::Btf("truncated .BTF.ext".into()))
}

/// Each table's per-section headers: (position of `sec_name_off`, section name).
fn section_headers(ext: &[u8], btf: &Btf) -> Result<Vec<(usize, String)>, Error> {
    if ext.len() < 8 || u16::from_le_bytes([ext[0], ext[1]]) != MAGIC {
        return Err(Error::Btf("bad .BTF.ext magic".into()));
    }
    let hdr_len = rd(ext, 4)? as usize;
    let mut tables = vec![(rd(ext, 8)?, rd(ext, 12)?), (rd(ext, 16)?, rd(ext, 20)?)];
    if hdr_len >= 32 {
        tables.push((rd(ext, 24)?, rd(ext, 28)?));
    }
    let mut out = Vec::new();
    for (off, len) in tables {
        if len == 0 {
            continue;
        }
        let base = hdr_len + off as usize;
        let end = base + len as usize;
        let rec_size = rd(ext, base)? as usize;
        let mut o = base + 4;
        while o < end {
            out.push((o, btf.str_at(rd(ext, o)?)?.to_owned()));
            o += 8 + rd(ext, o + 4)? as usize * rec_size;
        }
    }
    Ok(out)
}

/// Points the records of section `old` at section name `new` (added to the BTF strings).
pub fn rename_section(ext: &mut [u8], btf: &mut Btf, old: &str, new: &str) -> Result<usize, Error> {
    let heads = section_headers(ext, btf)?;
    let off = btf.add_string(new);
    let mut n = 0;
    for (pos, name) in heads {
        if name == old {
            ext[pos..pos + 4].copy_from_slice(&off.to_le_bytes());
            n += 1;
        }
    }
    Ok(n)
}

/// Every record of section `sec_name`.
pub fn records(ext: &[u8], btf: &Btf, sec_name: &str) -> Result<Vec<Record>, Error> {
    if ext.len() < 8 || u16::from_le_bytes([ext[0], ext[1]]) != MAGIC {
        return Err(Error::Btf("bad .BTF.ext magic".into()));
    }
    let hdr_len = rd(ext, 4)? as usize;
    let mut tables = vec![(Table::FuncInfo, rd(ext, 8)?, rd(ext, 12)?), (Table::LineInfo, rd(ext, 16)?, rd(ext, 20)?)];
    if hdr_len >= 32 {
        tables.push((Table::CoreRelo, rd(ext, 24)?, rd(ext, 28)?));
    }
    let mut out = Vec::new();
    for (table, off, len) in tables {
        if len == 0 {
            continue;
        }
        let base = hdr_len + off as usize;
        let end = base + len as usize;
        if end > ext.len() {
            return Err(Error::Btf(".BTF.ext table out of range".into()));
        }
        let rec_size = rd(ext, base)? as usize;
        if rec_size < 4 {
            return Err(Error::Btf(".BTF.ext record size too small".into()));
        }
        let mut o = base + 4;
        while o < end {
            let name = btf.str_at(rd(ext, o)?)?;
            let n = rd(ext, o + 4)? as usize;
            o += 8;
            for i in 0..n {
                let pos = o + i * rec_size;
                if name == sec_name {
                    out.push(Record { table, pos, insn_off: rd(ext, pos)? });
                }
            }
            o += n * rec_size;
        }
    }
    Ok(out)
}

/// Moves the records of `sec_name` for `delta` bytes inserted at byte `at`: records past `at`
/// move, and so does a CO-RE relocation at `at` (it belongs to the instruction that moved).
/// func_info and line_info records at `at` stay: they describe the entry, which the inserted
/// prefix now is (`tc_netns.go::withTCNetnsFilter` moves the entry's func/line metadata onto
/// `guard[0]`, because the verifier wants func#0's first func_info and line_info at offset 0).
pub fn shift(ext: &mut [u8], btf: &Btf, sec_name: &str, at: u32, delta: u32) -> Result<usize, Error> {
    let recs = records(ext, btf, sec_name)?;
    let mut moved = 0;
    for r in recs {
        let past = r.insn_off > at || (r.insn_off == at && r.table == Table::CoreRelo);
        if past {
            let v = r.insn_off.checked_add(delta).ok_or_else(|| Error::Btf("insn_off overflow".into()))?;
            ext[r.pos..r.pos + 4].copy_from_slice(&v.to_le_bytes());
            moved += 1;
        }
    }
    Ok(moved)
}
