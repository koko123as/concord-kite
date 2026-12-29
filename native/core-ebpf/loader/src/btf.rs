//! BTF (`.BTF` section / `/sys/kernel/btf/vmlinux`) reader and writer.
//!
//! Types are kept as raw records (`name_off`, `info`, `size_or_type` plus the kind's trailing
//! data) so a parsed blob serializes back byte for byte; edits only append types and strings
//! or change fields in place, which never renumbers existing type ids. The layout is the
//! kernel's `include/uapi/linux/btf.h`, the same one cilium/ebpf `btf` decodes.

use crate::Error;

pub const MAGIC: u16 = 0xeb9f;
const HDR_LEN: usize = 24;

pub const KIND_INT: u32 = 1;
pub const KIND_PTR: u32 = 2;
pub const KIND_ARRAY: u32 = 3;
pub const KIND_STRUCT: u32 = 4;
pub const KIND_UNION: u32 = 5;
pub const KIND_ENUM: u32 = 6;
pub const KIND_FWD: u32 = 7;
pub const KIND_TYPEDEF: u32 = 8;
pub const KIND_VOLATILE: u32 = 9;
pub const KIND_CONST: u32 = 10;
pub const KIND_RESTRICT: u32 = 11;
pub const KIND_FUNC: u32 = 12;
pub const KIND_FUNC_PROTO: u32 = 13;
pub const KIND_VAR: u32 = 14;
pub const KIND_DATASEC: u32 = 15;
pub const KIND_FLOAT: u32 = 16;
pub const KIND_DECL_TAG: u32 = 17;
pub const KIND_TYPE_TAG: u32 = 18;
pub const KIND_ENUM64: u32 = 19;

/// `BTF_INT_SIGNED`.
pub const INT_SIGNED: u32 = 1;
/// `BTF_VAR_GLOBAL_ALLOCATED`.
pub const VAR_GLOBAL: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Type {
    pub name_off: u32,
    pub info: u32,
    /// `size` or `type`, depending on the kind.
    pub size_type: u32,
    /// The kind's trailing data, raw little-endian.
    pub extra: Vec<u8>,
}

/// A `struct btf_member` / `btf_var_secinfo` / `btf_param` style 3×u32 or 2×u32 record.
fn words(b: &[u8]) -> impl Iterator<Item = u32> + '_ {
    b.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c))
}

impl Type {
    pub fn kind(&self) -> u32 {
        (self.info >> 24) & 0x1f
    }
    pub fn vlen(&self) -> usize {
        (self.info & 0xffff) as usize
    }
    pub fn kind_flag(&self) -> bool {
        self.info >> 31 != 0
    }
    pub fn info(kind: u32, vlen: usize, kind_flag: bool) -> u32 {
        (kind << 24) | (vlen as u32 & 0xffff) | ((kind_flag as u32) << 31)
    }

    /// `(name_off, type, offset)` of each STRUCT/UNION member (offset raw: bits, or
    /// bitfield size << 24 | bits with `kind_flag`).
    pub fn members(&self) -> Vec<(u32, u32, u32)> {
        let w: Vec<u32> = words(&self.extra).collect();
        w.as_chunks::<3>().0.iter().map(|c| (c[0], c[1], c[2])).collect()
    }
    pub fn set_members(&mut self, m: &[(u32, u32, u32)]) {
        self.extra = m.iter().flat_map(|&(a, b, c)| [a, b, c]).flat_map(u32::to_le_bytes).collect();
        self.info = Type::info(self.kind(), m.len(), self.kind_flag());
    }
    /// `(type, offset, size)` of each DATASEC entry.
    pub fn secinfos(&self) -> Vec<(u32, u32, u32)> {
        self.members()
    }
    /// `(type, index_type, nelems)` of an ARRAY.
    pub fn array(&self) -> Option<(u32, u32, u32)> {
        let w: Vec<u32> = words(&self.extra).collect();
        (self.kind() == KIND_ARRAY && w.len() == 3).then(|| (w[0], w[1], w[2]))
    }

    fn extra_len(kind: u32, vlen: usize) -> Result<usize, Error> {
        Ok(match kind {
            KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
            KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_FUNC
            | KIND_FLOAT | KIND_TYPE_TAG => 0,
            KIND_ARRAY => 12,
            KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
            KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
            _ => return Err(Error::Btf(format!("unknown BTF kind {kind}"))),
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Btf {
    /// `types[0]` is type id 1 (id 0 is `void`).
    pub types: Vec<Type>,
    pub strings: Vec<u8>,
    flags: u8,
}

impl Btf {
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        let rd = |o: usize| -> Result<u32, Error> {
            b.get(o..o + 4)
                .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                .ok_or_else(|| Error::Btf("truncated BTF header".into()))
        };
        if b.len() < HDR_LEN || u16::from_le_bytes([b[0], b[1]]) != MAGIC {
            return Err(Error::Btf("bad BTF magic (only little-endian BTF is supported)".into()));
        }
        if b[2] != 1 {
            return Err(Error::Btf(format!("unsupported BTF version {}", b[2])));
        }
        let hdr_len = rd(4)? as usize;
        let (type_off, type_len, str_off, str_len) = (rd(8)?, rd(12)?, rd(16)?, rd(20)?);
        let tbase = hdr_len + type_off as usize;
        let sbase = hdr_len + str_off as usize;
        let tdata =
            b.get(tbase..tbase + type_len as usize).ok_or_else(|| Error::Btf("type section out of range".into()))?;
        let strings = b
            .get(sbase..sbase + str_len as usize)
            .ok_or_else(|| Error::Btf("string section out of range".into()))?
            .to_vec();
        let mut types = Vec::new();
        let mut o = 0usize;
        while o < tdata.len() {
            let w = |k: usize| -> Result<u32, Error> {
                tdata
                    .get(o + k..o + k + 4)
                    .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                    .ok_or_else(|| Error::Btf("truncated BTF type".into()))
            };
            let (name_off, info, size_type) = (w(0)?, w(4)?, w(8)?);
            let kind = (info >> 24) & 0x1f;
            let n = Type::extra_len(kind, (info & 0xffff) as usize)?;
            let extra = tdata.get(o + 12..o + 12 + n).ok_or_else(|| Error::Btf("truncated BTF type".into()))?.to_vec();
            types.push(Type { name_off, info, size_type, extra });
            o += 12 + n;
        }
        Ok(Self { types, strings, flags: b[3] })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut t = Vec::new();
        for ty in &self.types {
            t.extend_from_slice(&ty.name_off.to_le_bytes());
            t.extend_from_slice(&ty.info.to_le_bytes());
            t.extend_from_slice(&ty.size_type.to_le_bytes());
            t.extend_from_slice(&ty.extra);
        }
        let mut out = Vec::with_capacity(HDR_LEN + t.len() + self.strings.len());
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.push(1);
        out.push(self.flags);
        out.extend_from_slice(&(HDR_LEN as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(t.len() as u32).to_le_bytes());
        out.extend_from_slice(&(t.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&t);
        out.extend_from_slice(&self.strings);
        out
    }

    /// Type by id (1-based); `None` for `void` or an unknown id.
    pub fn get(&self, id: u32) -> Option<&Type> {
        id.checked_sub(1).and_then(|i| self.types.get(i as usize))
    }
    pub fn get_mut(&mut self, id: u32) -> Option<&mut Type> {
        id.checked_sub(1).and_then(move |i| self.types.get_mut(i as usize))
    }

    pub fn str_at(&self, off: u32) -> Result<&str, Error> {
        crate::elf::cstr(&self.strings, off as usize).map_err(|_| Error::Btf(format!("bad BTF string offset {off}")))
    }

    pub fn name(&self, id: u32) -> Result<&str, Error> {
        let t = self.get(id).ok_or_else(|| Error::Btf(format!("unknown BTF type id {id}")))?;
        self.str_at(t.name_off)
    }

    /// Offset of `s` in the string section, appending it when absent.
    pub fn add_string(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        let mut start = 0;
        for (i, &c) in self.strings.iter().enumerate() {
            if c == 0 {
                if &self.strings[start..i] == s.as_bytes() {
                    return start as u32;
                }
                start = i + 1;
            }
        }
        if self.strings.is_empty() {
            self.strings.push(0);
        }
        crate::elf::push_str(&mut self.strings, s)
    }

    /// Appends a type and returns its id.
    pub fn add_type(&mut self, t: Type) -> u32 {
        self.types.push(t);
        self.types.len() as u32
    }

    /// First type of `kind` named `name`.
    pub fn find(&self, kind: u32, name: &str) -> Option<u32> {
        self.types
            .iter()
            .position(|t| t.kind() == kind && self.str_at(t.name_off).ok() == Some(name))
            .map(|i| i as u32 + 1)
    }

    /// Follows TYPEDEF / VOLATILE / CONST / RESTRICT / TYPE_TAG to the underlying type.
    pub fn skip_mods(&self, mut id: u32) -> Result<u32, Error> {
        for _ in 0..64 {
            match self.get(id) {
                Some(t)
                    if matches!(
                        t.kind(),
                        KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG
                    ) =>
                {
                    id = t.size_type
                }
                Some(_) => return Ok(id),
                None => return Err(Error::Btf(format!("unknown BTF type id {id}"))),
            }
        }
        Err(Error::Btf("BTF modifier chain too long".into()))
    }

    /// Byte size of a type (`btf__resolve_size`).
    pub fn size_of(&self, id: u32) -> Result<u32, Error> {
        let id = self.skip_mods(id)?;
        let t = self.get(id).unwrap();
        Ok(match t.kind() {
            KIND_INT | KIND_STRUCT | KIND_UNION | KIND_ENUM | KIND_ENUM64 | KIND_DATASEC | KIND_FLOAT => t.size_type,
            KIND_PTR => 8,
            KIND_ARRAY => {
                let (elem, _, n) = t.array().unwrap();
                self.size_of(elem)?.checked_mul(n).ok_or_else(|| Error::Btf("array size overflow".into()))?
            }
            k => return Err(Error::Btf(format!("BTF kind {k} has no size"))),
        })
    }

    /// A signed 32-bit `int`, reusing an existing one.
    pub fn int_type(&mut self, name: &str, bytes: u32, signed: bool) -> u32 {
        let enc = if signed { INT_SIGNED } else { 0 };
        let want = (enc << 24) | (bytes * 8);
        if let Some(i) = self.types.iter().position(|t| {
            t.kind() == KIND_INT
                && t.size_type == bytes
                && t.extra.len() == 4
                && u32::from_le_bytes(t.extra[..4].try_into().unwrap()) == want
                && self.str_at(t.name_off).ok() == Some(name)
        }) {
            return i as u32 + 1;
        }
        let n = self.add_string(name);
        self.add_type(Type {
            name_off: n,
            info: Type::info(KIND_INT, 0, false),
            size_type: bytes,
            extra: want.to_le_bytes().to_vec(),
        })
    }

    pub fn add_ptr(&mut self, target: u32) -> u32 {
        self.add_type(Type { name_off: 0, info: Type::info(KIND_PTR, 0, false), size_type: target, extra: vec![] })
    }

    pub fn add_array(&mut self, elem: u32, index: u32, nelems: u32) -> u32 {
        self.add_type(Type {
            name_off: 0,
            info: Type::info(KIND_ARRAY, 0, false),
            size_type: 0,
            extra: [elem, index, nelems].into_iter().flat_map(u32::to_le_bytes).collect(),
        })
    }

    /// `int (*)[n]`, the libbpf `__uint(name, n)` encoding of a BTF map field.
    pub fn add_uint_field(&mut self, n: u32) -> u32 {
        let int = self.int_type("int", 4, true);
        let index = self.int_type("__ARRAY_SIZE_TYPE__", 4, false);
        let arr = self.add_array(int, index, n);
        self.add_ptr(arr)
    }
}
