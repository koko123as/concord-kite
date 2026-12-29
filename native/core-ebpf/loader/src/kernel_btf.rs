//! The running kernel's BTF (`/sys/kernel/btf/vmlinux`, raw BTF, no ELF wrapper).
//!
//! `native/map_count.bpf.c` reaches `struct bpf_map` / `struct bpf_iter__bpf_map` /
//! `struct bpf_iter_meta` through CO-RE field relocations and calls the
//! `bpf_map_sum_elem_count` kfunc; cilium/ebpf resolves both against kernel BTF
//! (`btf.LoadKernelSpec`) when `map_count.go::readKernelMapCounts` loads it. The hand-built
//! program (`core-ebpf-asm::map_count`) takes the resolved values instead, read here.
//!
//! Missing BTF, a missing field or a missing kfunc is an error the caller treats like the Go
//! code treats a failed map_count load: kernel element counts are unavailable and bounded
//! enumeration stays (`map_count.go` header comment).

use core_ebpf_asm::map_count::{MapCountLayout, ITER_TARGET, KFUNC};

use crate::{
    btf::{self, Btf},
    Error,
};

pub const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

/// Kernel BTF ids `sb_map_count` needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapCountIds {
    /// `bpf_map_sum_elem_count` (the `call_kfunc` immediate).
    pub kfunc: u32,
    /// `bpf_iter_bpf_map` (the program's `attach_btf_id`).
    pub iter_target: u32,
}

#[derive(Clone, Debug)]
pub struct KernelBtf {
    btf: Btf,
}

impl KernelBtf {
    pub fn parse(raw: &[u8]) -> Result<Self, Error> {
        Ok(Self { btf: Btf::parse(raw)? })
    }

    /// Reads [`VMLINUX`].
    pub fn load() -> Result<Self, Error> {
        let raw = std::fs::read(VMLINUX).map_err(|e| Error::Io(format!("read {VMLINUX}: {e}")))?;
        Self::parse(&raw)
    }

    pub fn btf(&self) -> &Btf {
        &self.btf
    }

    /// Type id of the FUNC `name` (kfunc or iterator target).
    pub fn func_id(&self, name: &str) -> Result<u32, Error> {
        self.btf.find(btf::KIND_FUNC, name).ok_or_else(|| Error::Btf(format!("kernel BTF has no function {name}")))
    }

    /// Byte offset of `member` in `struct name`, looking through anonymous struct / union
    /// members (`__bpf_md_ptr` wraps each iterator context field in one). Bitfields and
    /// fields not on a byte boundary are refused (CO-RE byte-offset relocations cannot
    /// express them either).
    pub fn member_offset(&self, name: &str, member: &str) -> Result<u32, Error> {
        let id = self
            .btf
            .types
            .iter()
            .position(|t| t.kind() == btf::KIND_STRUCT && self.btf.str_at(t.name_off).ok() == Some(name))
            .map(|i| i as u32 + 1)
            .ok_or_else(|| Error::Btf(format!("kernel BTF has no struct {name}")))?;
        let bits = self
            .find_member(id, member, 0, 0)?
            .ok_or_else(|| Error::Btf(format!("kernel BTF struct {name} has no field {member}")))?;
        if !bits.is_multiple_of(8) {
            return Err(Error::Btf(format!("{name}.{member} is not byte aligned")));
        }
        Ok(bits / 8)
    }

    fn find_member(&self, id: u32, member: &str, base: u32, depth: u32) -> Result<Option<u32>, Error> {
        if depth > 16 {
            return Err(Error::Btf("anonymous member nesting too deep".into()));
        }
        let t = self.btf.get(id).ok_or_else(|| Error::Btf(format!("unknown BTF type id {id}")))?;
        let kind_flag = t.kind_flag();
        for (name_off, ty, raw) in t.members() {
            let (bits, bitfield) = if kind_flag { (raw & 0x00ff_ffff, raw >> 24) } else { (raw, 0) };
            let name = self.btf.str_at(name_off)?;
            if name == member {
                if bitfield != 0 {
                    return Err(Error::Btf(format!("field {member} is a bitfield")));
                }
                return Ok(Some(base + bits));
            }
            if name.is_empty() {
                let inner = self.btf.skip_mods(ty)?;
                if matches!(self.btf.get(inner).map(|t| t.kind()), Some(btf::KIND_STRUCT | btf::KIND_UNION)) {
                    if let Some(o) = self.find_member(inner, member, base + bits, depth + 1)? {
                        return Ok(Some(o));
                    }
                }
            }
        }
        Ok(None)
    }

    fn off16(&self, s: &str, m: &str) -> Result<i16, Error> {
        let o = self.member_offset(s, m)?;
        i16::try_from(o).map_err(|_| Error::Btf(format!("{s}.{m} offset {o} does not fit an instruction offset")))
    }

    /// The offsets the C object's CO-RE relocations resolve to on this kernel.
    pub fn map_count_layout(&self) -> Result<MapCountLayout, Error> {
        Ok(MapCountLayout {
            iter_meta: self.off16("bpf_iter__bpf_map", "meta")?,
            iter_map: self.off16("bpf_iter__bpf_map", "map")?,
            meta_seq: self.off16("bpf_iter_meta", "seq")?,
            map_id: self.off16("bpf_map", "id")?,
            map_max_entries: self.off16("bpf_map", "max_entries")?,
            map_elem_count: self.off16("bpf_map", "elem_count")?,
        })
    }

    pub fn map_count_ids(&self) -> Result<MapCountIds, Error> {
        Ok(MapCountIds { kfunc: self.func_id(KFUNC)?, iter_target: self.func_id(ITER_TARGET)? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btf::Type;

    fn member(b: &mut Btf, name: &str, ty: u32, off: u32) -> (u32, u32, u32) {
        (b.add_string(name), ty, off)
    }

    fn st(b: &mut Btf, name: &str, kind: u32, size: u32, kind_flag: bool, m: &[(u32, u32, u32)]) -> u32 {
        let n = b.add_string(name);
        let mut t = Type { name_off: n, info: Type::info(kind, 0, kind_flag), size_type: size, extra: vec![] };
        t.set_members(m);
        b.add_type(t)
    }

    fn func(b: &mut Btf, name: &str, proto: u32) -> u32 {
        let n = b.add_string(name);
        b.add_type(Type { name_off: n, info: Type::info(btf::KIND_FUNC, 0, false), size_type: proto, extra: vec![] })
    }

    /// A vmlinux-shaped blob: `struct bpf_map` with fields at kernel-like offsets, the
    /// iterator context with `__bpf_md_ptr` anonymous unions, and the two FUNCs.
    pub(crate) fn synthetic_vmlinux() -> Vec<u8> {
        let mut b = Btf::default();
        let u32t = b.int_type("u32", 4, false);
        let s64 = b.int_type("s64", 8, true);
        let u64t = b.int_type("u64", 8, false);
        let p_s64 = b.add_ptr(s64);
        let seq_fwd = {
            let n = b.add_string("seq_file");
            b.add_type(Type { name_off: n, info: Type::info(btf::KIND_FWD, 0, false), size_type: 0, extra: vec![] })
        };
        let p_seq = b.add_ptr(seq_fwd);
        // struct bpf_map: a bitfield-flagged struct (kind_flag) like many kernel structs.
        let pad = member(&mut b, "ops", u64t, 0);
        let lock = member(&mut b, "frozen", u32t, (1 << 24) | 64); // 1-bit bitfield
        let mt = member(&mut b, "map_type", u32t, 96);
        let id = member(&mut b, "id", u32t, 8 * 88);
        let me = member(&mut b, "max_entries", u32t, 8 * 36);
        let ec = member(&mut b, "elem_count", p_s64, 8 * 232);
        let bpf_map = st(&mut b, "bpf_map", btf::KIND_STRUCT, 256, true, &[pad, lock, mt, me, id, ec]);
        let p_map = b.add_ptr(bpf_map);
        let meta_seq = member(&mut b, "seq", p_seq, 0);
        let sn = member(&mut b, "session_id", u64t, 64);
        let meta = st(&mut b, "bpf_iter_meta", btf::KIND_STRUCT, 24, false, &[meta_seq, sn]);
        let p_meta = b.add_ptr(meta);
        // __bpf_md_ptr(type, name): union { type name; __u64 :64; } __attribute__((aligned(8)))
        let um = member(&mut b, "meta", p_meta, 0);
        let u1 = st(&mut b, "", btf::KIND_UNION, 8, false, &[um]);
        let umap = member(&mut b, "map", p_map, 0);
        let u2 = st(&mut b, "", btf::KIND_UNION, 8, false, &[umap]);
        // reach the second union through a typedef to exercise skip_mods
        let td = {
            let n = b.add_string("md_map_t");
            b.add_type(Type {
                name_off: n,
                info: Type::info(btf::KIND_TYPEDEF, 0, false),
                size_type: u2,
                extra: vec![],
            })
        };
        let a1 = member(&mut b, "", u1, 0);
        let a2 = member(&mut b, "", td, 64);
        st(&mut b, "bpf_iter__bpf_map", btf::KIND_STRUCT, 16, false, &[a1, a2]);
        let proto = b.add_type(Type {
            name_off: 0,
            info: Type::info(btf::KIND_FUNC_PROTO, 0, false),
            size_type: s64,
            extra: vec![],
        });
        func(&mut b, "bpf_map_sum_elem_count", proto);
        func(&mut b, "bpf_iter_bpf_map", proto);
        b.to_bytes()
    }

    #[test]
    fn resolves_map_count_layout_through_anonymous_unions() {
        let k = KernelBtf::parse(&synthetic_vmlinux()).unwrap();
        let l = k.map_count_layout().unwrap();
        assert_eq!(
            l,
            MapCountLayout {
                iter_meta: 0,
                iter_map: 8,
                meta_seq: 0,
                map_id: 88,
                map_max_entries: 36,
                map_elem_count: 232
            }
        );
        assert_eq!(l, MapCountLayout::with_map_fields(88, 36, 232));
    }

    #[test]
    fn resolves_kfunc_and_iterator_ids() {
        let raw = synthetic_vmlinux();
        let k = KernelBtf::parse(&raw).unwrap();
        let ids = k.map_count_ids().unwrap();
        assert_ne!(ids.kfunc, ids.iter_target);
        assert_eq!(k.btf().name(ids.kfunc).unwrap(), "bpf_map_sum_elem_count");
        assert_eq!(k.btf().name(ids.iter_target).unwrap(), "bpf_iter_bpf_map");
        assert_eq!(k.btf().get(ids.kfunc).unwrap().kind(), btf::KIND_FUNC);
    }

    #[test]
    fn missing_pieces_are_errors() {
        let k = KernelBtf::parse(&synthetic_vmlinux()).unwrap();
        assert!(k.member_offset("bpf_map", "nope").is_err());
        assert!(k.member_offset("no_such_struct", "id").is_err());
        assert!(matches!(k.member_offset("bpf_map", "frozen"), Err(Error::Btf(m)) if m.contains("bitfield")));
        assert!(k.func_id("bpf_no_such_kfunc").is_err());
        // a FWD named like a struct is not the struct
        assert!(k.member_offset("seq_file", "x").is_err());
    }

    #[test]
    fn kernel_without_elem_count_is_reported() {
        // 6.5 and older: no bpf_map.elem_count, no kfunc.
        let mut b = Btf::default();
        let u32t = b.int_type("u32", 4, false);
        let id = member(&mut b, "id", u32t, 0);
        st(&mut b, "bpf_map", btf::KIND_STRUCT, 8, false, &[id]);
        let k = KernelBtf::parse(&b.to_bytes()).unwrap();
        assert!(k.map_count_layout().is_err());
        assert!(k.map_count_ids().is_err());
    }

    #[test]
    fn rejects_bad_blobs() {
        assert!(KernelBtf::parse(b"").is_err());
        assert!(KernelBtf::parse(&[0u8; 24]).is_err());
        let mut raw = synthetic_vmlinux();
        raw.truncate(raw.len() - 5);
        assert!(KernelBtf::parse(&raw).is_err());
    }

    #[test]
    fn btf_round_trips() {
        let raw = synthetic_vmlinux();
        assert_eq!(Btf::parse(&raw).unwrap().to_bytes(), raw);
    }

    /// Reads the real vmlinux BTF when the kernel has one (no privilege needed).
    #[test]
    fn host_vmlinux_parses_when_present() {
        let Ok(k) = KernelBtf::load() else { return };
        assert!(k.member_offset("bpf_map", "id").is_ok());
        assert_eq!(
            Btf::parse(&std::fs::read(VMLINUX).unwrap()).unwrap().to_bytes().len(),
            std::fs::read(VMLINUX).unwrap().len()
        );
    }
}
