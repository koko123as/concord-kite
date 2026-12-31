//! Load-time object specialization, applied to the ELF image before aya parses it.
//!
//! sing-ebpf (cilium/ebpf) edits the parsed `CollectionSpec` instead; each step names the Go
//! function it follows:
//!
//! * kernel program names – `loader.go::loadObjectProgramsWithOptions`
//!   (`program.Name = selections[index].kernelProgramName`, missing section is an error);
//! * map type / size / flags / kernel name overrides – `loader.go::loadObjectMaps`
//!   (`validateKernelObjectName`, the `UnspecifiedMap` / `maxEntries == 0` check, key/value
//!   size and type overrides, missing map is an error), which is how
//!   `shared_network_backend.go` turns the `shared_*_source_*` hash declarations into LPM
//!   tries and `cgroup_maps.go` sizes every map from the capacity plan;
//! * SK_STORAGE – cilium/ebpf hands the kernel key/value BTF for a `SkStorage` spec
//!   (`cgroup_maps.go` passes `cgroupSocketPeerStorageKeyType/ValueType`); aya only does that
//!   for BTF map definitions, so a classic `maps` definition overridden to SK_STORAGE is moved
//!   into `.maps` with a synthesized BTF definition (`int` key, byte-array value);
//! * netns guards – `tc_netns.go::withTCNetnsFilter` (the four `local_egress_*` classifiers)
//!   and `cgroup_netns.go::withCgroupNetnsFilter` (every cgroup sock_addr program): the guard
//!   from `core-ebpf-asm::probes` is put in front of the entry instruction, relocations,
//!   symbols and `.BTF.ext` records behind it move, and the entry's func_info / line_info and
//!   symbol stay on the first guard instruction.
//!
//! * program selection – when the plan selects programs, the others are hidden from aya (their
//!   sections lose `SHF_EXECINSTR`), as `loadObjectProgramsWithOptions` deletes unselected
//!   programs from the spec; a selected cgroup section gets the name aya derives the program
//!   type and attach type from (`cgroup/connect4_cookie_udp` -> `cgroup/connect4`), which
//!   `programSelection.attachType` sets in Go; its `.BTF.ext` records follow the new name.
//!
//! Divergence (aya, not cilium): maps the plan does not name stay in the object with their
//! declared (size 1) definitions instead of being dropped, because aya relocates every function
//! of the object.

use std::collections::{BTreeMap, HashSet};

use core_ebpf_asm::probes::{cgroup_netns_guard, tc_netns_guard, TC_NETNS_GUARDED_SECTIONS};

use crate::{
    btf::{self, Btf, Type},
    btf_ext,
    elf::{self, Elf, Sym},
    Error,
};

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
pub const BPF_MAP_TYPE_SOCKMAP: u32 = 15;
pub const BPF_MAP_TYPE_SK_STORAGE: u32 = 24;
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;
pub const BPF_F_NO_PREALLOC: u32 = 1;
/// `kernelObjectNameLimit` (`BPF_OBJ_NAME_LEN - 1`).
pub const KERNEL_OBJECT_NAME_LIMIT: usize = 15;

const LEGACY_MAPS: &str = "maps";
const BTF_MAPS: &str = ".maps";
/// aya / `bpf_compat.h` `struct bpf_map_def`: type, key_size, value_size, max_entries,
/// map_flags (then id, pinning, untouched).
const LEGACY_DEF_FIELDS: usize = 5;
const INSN: usize = 8;

/// `loader.go::mapSpecOverride` (metadata lives in the runtime, not here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapOverride {
    /// Kernel name (`sb_*`).
    pub name: String,
    pub map_type: u32,
    pub max_entries: u32,
    pub flags: u32,
    /// 0 keeps the object's key size.
    pub key_size: u32,
    /// 0 keeps the object's value size.
    pub value_size: u32,
}

/// `loader.go::programSelection` (the attach type is the attach step's business).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramSelection {
    pub section: String,
    pub kernel_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// By C map name.
    pub maps: BTreeMap<String, MapOverride>,
    pub programs: Vec<ProgramSelection>,
    /// `prepareTCNetnsFilter` result; 0 leaves the classifiers alone.
    pub tc_netns_cookie: u64,
    /// `prepareCgroupNetnsFilter` result; 0 leaves the cgroup programs alone.
    pub cgroup_netns_cookie: u64,
}

/// `loader.go::validateKernelObjectName`.
pub fn validate_kernel_object_name(name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::Plan("empty eBPF kernel object name".into()));
    }
    if name.len() > KERNEL_OBJECT_NAME_LIMIT {
        return Err(Error::Plan(format!(
            "eBPF kernel object name {name} exceeds the {KERNEL_OBJECT_NAME_LIMIT}-byte limit"
        )));
    }
    Ok(())
}

struct Obj {
    elf: Elf,
    syms: Vec<Sym>,
    btf: Option<Btf>,
    btf_dirty: bool,
}

impl Obj {
    fn strtab(&mut self) -> &mut Vec<u8> {
        let i = self.elf.strtab_index().expect("checked at parse");
        &mut self.elf.sections[i].data
    }
    fn sym_name(&self, s: &Sym) -> Result<String, Error> {
        self.elf.sym_name(s).map(str::to_owned)
    }
    fn rename_symbol(&mut self, idx: usize, name: &str) {
        let off = elf::push_str(self.strtab(), name);
        self.syms[idx].name = off;
    }
    fn find_symbol(&self, section: usize, name: &str) -> Result<Option<usize>, Error> {
        for (i, s) in self.syms.iter().enumerate() {
            if s.shndx as usize == section && s.kind() != 3 && self.sym_name(s)? == name {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
    /// The program's entry: the global function at the lowest offset of its section.
    fn entry_symbol(&self, section: usize) -> Option<usize> {
        self.syms
            .iter()
            .enumerate()
            .filter(|(_, s)| s.shndx as usize == section && s.kind() == elf::STT_FUNC && s.info >> 4 == elf::STB_GLOBAL)
            .min_by_key(|(_, s)| s.value)
            .map(|(i, _)| i)
    }
}

/// Applies `plan` to the object image.
pub fn rewrite(object: &[u8], plan: &Plan) -> Result<Vec<u8>, Error> {
    for o in plan.maps.values() {
        validate_kernel_object_name(&o.name)?;
    }
    for (c, o) in &plan.maps {
        if o.map_type == 0 || (o.max_entries == 0 && o.map_type != BPF_MAP_TYPE_SK_STORAGE) {
            return Err(Error::Plan(format!("invalid eBPF map override for {c}")));
        }
    }
    let elf = Elf::parse(object)?;
    let syms = elf.symbols()?;
    elf.strtab_index()?;
    let btf = match elf.section_index(".BTF") {
        Some(i) => Some(Btf::parse(&elf.sections[i].data)?),
        None => None,
    };
    let mut obj = Obj { elf, syms, btf, btf_dirty: false };

    if plan.tc_netns_cookie != 0 {
        let guard = tc_netns_guard(plan.tc_netns_cookie).to_bytes().map_err(|e| Error::Plan(e.to_string()))?;
        for sec in TC_NETNS_GUARDED_SECTIONS {
            if let Some(i) = obj.elf.section_index(sec) {
                prepend(&mut obj, i, &guard)?;
            }
        }
    }
    if plan.cgroup_netns_cookie != 0 {
        let guard = cgroup_netns_guard(plan.cgroup_netns_cookie).to_bytes().map_err(|e| Error::Plan(e.to_string()))?;
        let sections: Vec<usize> = (0..obj.elf.sections.len())
            .filter(|&i| is_cgroup_sock_addr(&obj.elf.sections[i].name) && !obj.elf.sections[i].data.is_empty())
            .collect();
        for i in sections {
            prepend(&mut obj, i, &guard)?;
        }
    }

    rename_programs(&mut obj, &plan.programs)?;
    for (c, o) in &plan.maps {
        override_map(&mut obj, c, o)?;
    }

    let Obj { mut elf, syms, btf, btf_dirty } = obj;
    elf.set_symbols(&syms)?;
    if btf_dirty {
        let i = elf.section_index(".BTF").expect("dirty BTF came from the object");
        elf.sections[i].data = btf.expect("dirty BTF").to_bytes();
    }
    Ok(elf.write())
}

/// `CGroupSockAddr` sections (connect / sendmsg / recvmsg / getpeername); the release hooks
/// are `CGroupSock` and stay unguarded (`withCgroupNetnsFilter`).
fn is_cgroup_sock_addr(section: &str) -> bool {
    ["cgroup/connect", "cgroup/sendmsg", "cgroup/recvmsg", "cgroup/getpeername"].iter().any(|p| section.starts_with(p))
}

/// The section name aya parses for a cgroup program section with a sing-ebpf suffix.
pub fn aya_section_name(section: &str) -> Option<&'static str> {
    const BASES: [&str; 9] = [
        "connect4",
        "connect6",
        "sendmsg4",
        "sendmsg6",
        "recvmsg4",
        "recvmsg6",
        "getpeername4",
        "getpeername6",
        "sock_release",
    ];
    const CANON: [&str; 9] = [
        "cgroup/connect4",
        "cgroup/connect6",
        "cgroup/sendmsg4",
        "cgroup/sendmsg6",
        "cgroup/recvmsg4",
        "cgroup/recvmsg6",
        "cgroup/getpeername4",
        "cgroup/getpeername6",
        "cgroup/sock_release",
    ];
    let rest = section.strip_prefix("cgroup/")?;
    BASES.iter().position(|b| rest == *b || rest.strip_prefix(b).is_some_and(|t| t.starts_with('_'))).map(|i| CANON[i])
}

const SHF_EXECINSTR: u64 = 4;

fn rename_programs(obj: &mut Obj, programs: &[ProgramSelection]) -> Result<(), Error> {
    let mut seen = HashSet::new();
    for p in programs {
        validate_kernel_object_name(&p.kernel_name)?;
        if !seen.insert(p.kernel_name.as_str()) {
            return Err(Error::Plan(format!("kernel program name {} selected twice", p.kernel_name)));
        }
    }
    let existing: HashSet<String> =
        obj.syms.iter().filter(|s| s.kind() == elf::STT_FUNC).map(|s| obj.sym_name(s)).collect::<Result<_, _>>()?;
    for p in programs {
        let sec = obj
            .elf
            .section_index(&p.section)
            .ok_or_else(|| Error::Plan(format!("eBPF object is missing program section {}", p.section)))?;
        let entry = obj
            .entry_symbol(sec)
            .ok_or_else(|| Error::Plan(format!("eBPF program section has no program: {}", p.section)))?;
        let current = obj.sym_name(&obj.syms[entry])?;
        if current != p.kernel_name && existing.contains(&p.kernel_name) {
            return Err(Error::Plan(format!(
                "kernel program name {} is already a function of the object",
                p.kernel_name
            )));
        }
        obj.rename_symbol(entry, &p.kernel_name);
    }
    if programs.is_empty() {
        return Ok(());
    }
    let selected: HashSet<usize> = programs.iter().filter_map(|p| obj.elf.section_index(&p.section)).collect();
    for i in 0..obj.elf.sections.len() {
        let s = &obj.elf.sections[i];
        if s.hdr.flags & SHF_EXECINSTR == 0 || s.data.is_empty() || s.name.starts_with(".text") {
            continue;
        }
        if !selected.contains(&i) {
            obj.elf.sections[i].hdr.flags &= !SHF_EXECINSTR;
            continue;
        }
        let old = s.name.clone();
        if let Some(canon) = aya_section_name(&old).filter(|c| *c != old) {
            if let Some(j) = obj.elf.section_index(canon) {
                if selected.contains(&j) {
                    return Err(Error::Plan(format!("two selected programs map to section {canon}")));
                }
                // An unselected program already sits under the canonical name (`recvmsg6` when
                // `recvmsg6_mapped` is selected): move it, and its .BTF.ext records, out of the
                // way under a name aya ignores, as `loadObjectPrograms` simply leaves it unloaded.
                hide_section(obj, j)?;
            }
            obj.elf.rename_section(i, canon);
            if let (Some(btf), Some(x)) = (obj.btf.as_mut(), obj.elf.section_index(".BTF.ext")) {
                btf_ext::rename_section(&mut obj.elf.sections[x].data, btf, &old, canon)?;
                obj.btf_dirty = true;
            }
        }
    }
    Ok(())
}

/// The name an unselected program section `idx` is moved to when a selected one needs its
/// canonical name: not executable, and of no kind aya-obj parses (`EbpfSectionKind::Undefined`).
pub fn hidden_section_name(idx: usize) -> String {
    format!(".kite.unselected.{idx}")
}

fn hide_section(obj: &mut Obj, idx: usize) -> Result<(), Error> {
    let old = obj.elf.sections[idx].name.clone();
    let new = hidden_section_name(idx);
    obj.elf.sections[idx].hdr.flags &= !SHF_EXECINSTR;
    obj.elf.rename_section(idx, &new);
    if let (Some(btf), Some(x)) = (obj.btf.as_mut(), obj.elf.section_index(".BTF.ext")) {
        btf_ext::rename_section(&mut obj.elf.sections[x].data, btf, &old, &new)?;
        obj.btf_dirty = true;
    }
    Ok(())
}

/// Inserts `prefix` in front of the program in section `sec`.
fn prepend(obj: &mut Obj, sec: usize, prefix: &[u8]) -> Result<(), Error> {
    let entry = obj
        .entry_symbol(sec)
        .ok_or_else(|| Error::Plan(format!("eBPF program section has no program: {}", obj.elf.sections[sec].name)))?;
    let at = obj.syms[entry].value;
    let d = prefix.len() as u64;
    if !(at as usize).is_multiple_of(INSN) || !prefix.len().is_multiple_of(INSN) {
        return Err(Error::Plan("unaligned instruction offset".into()));
    }
    // bpf-to-bpf calls inside the section are pc-relative; they stay right only if nothing
    // of the section sits in front of the entry (true for one program per section).
    if at != 0 {
        return Err(Error::Plan(format!(
            "program in {} does not start its section; refusing to insert a guard",
            obj.elf.sections[sec].name
        )));
    }
    let data = &mut obj.elf.sections[sec].data;
    data.splice(at as usize..at as usize, prefix.iter().copied());
    for (i, s) in obj.syms.iter_mut().enumerate() {
        if s.shndx as usize != sec {
            continue;
        }
        if i == entry {
            s.size += d;
        } else if s.value > at {
            s.value += d;
        }
    }
    if let Some(r) = obj.elf.rel_section_for(sec) {
        let mut rels = obj.elf.rels(r)?;
        for rel in &mut rels {
            if rel.offset >= at {
                rel.offset += d;
            }
        }
        obj.elf.set_rels(r, &rels);
    }
    if let (Some(btf), Some(x)) = (obj.btf.as_ref(), obj.elf.section_index(".BTF.ext")) {
        let name = obj.elf.sections[sec].name.clone();
        btf_ext::shift(&mut obj.elf.sections[x].data, btf, &name, at as u32, d as u32)?;
    }
    Ok(())
}

fn override_map(obj: &mut Obj, c_name: &str, o: &MapOverride) -> Result<(), Error> {
    let missing = || Error::Plan(format!("eBPF object is missing map {c_name}"));
    if let Some(sec) = obj.elf.section_index(LEGACY_MAPS) {
        if let Some(idx) = obj.find_symbol(sec, c_name)? {
            if o.map_type == BPF_MAP_TYPE_SK_STORAGE {
                return legacy_to_btf_map(obj, sec, idx, o);
            }
            let off = obj.syms[idx].value as usize;
            let def = &mut obj.elf.sections[sec].data;
            if def.len() < off + LEGACY_DEF_FIELDS * 4 {
                return Err(Error::Elf("map definition out of range"));
            }
            let field = |i: usize| off + i * 4;
            let old_key = u32::from_le_bytes(def[field(1)..field(1) + 4].try_into().unwrap());
            let old_value = u32::from_le_bytes(def[field(2)..field(2) + 4].try_into().unwrap());
            let vals = [
                o.map_type,
                if o.key_size != 0 { o.key_size } else { old_key },
                if o.value_size != 0 { o.value_size } else { old_value },
                o.max_entries,
                o.flags,
            ];
            for (i, v) in vals.into_iter().enumerate() {
                def[field(i)..field(i) + 4].copy_from_slice(&v.to_le_bytes());
            }
            obj.rename_symbol(idx, &o.name);
            rename_datasec_var(obj, LEGACY_MAPS, c_name, Some(&o.name))?;
            return Ok(());
        }
    }
    let sec = obj.elf.section_index(BTF_MAPS).ok_or_else(missing)?;
    let idx = obj.find_symbol(sec, c_name)?.ok_or_else(missing)?;
    btf_map_override(obj, c_name, o)?;
    obj.rename_symbol(idx, &o.name);
    Ok(())
}

/// Keeps the object's `maps` DATASEC in step with a renamed (`Some`) or moved (`None`) classic
/// map symbol: aya fixes DATASEC offsets up by looking each VAR's name up in the symbol table,
/// so a VAR still carrying the C name of a renamed symbol fails the load
/// (`SymbolOffsetNotFound`).
fn rename_datasec_var(obj: &mut Obj, section: &str, old: &str, new: Option<&str>) -> Result<(), Error> {
    let Some(btf) = obj.btf.as_mut() else { return Ok(()) };
    let Some(ds) = btf.find(btf::KIND_DATASEC, section) else { return Ok(()) };
    let mut entries = btf.get(ds).unwrap().secinfos();
    let mut hit = None;
    for (i, (var, _, _)) in entries.iter().enumerate() {
        if btf.name(*var)? == old {
            hit = Some(i);
            break;
        }
    }
    let Some(i) = hit else { return Ok(()) };
    match new {
        Some(n) => {
            let var = entries[i].0;
            let off = btf.add_string(n);
            btf.get_mut(var).unwrap().name_off = off;
        }
        None => {
            entries.remove(i);
            btf.get_mut(ds).unwrap().set_members(&entries);
        }
    }
    obj.btf_dirty = true;
    Ok(())
}

/// The VAR of `.maps` named `name`: (datasec id, var id, struct id).
fn btf_map_var(btf: &Btf, name: &str) -> Result<(u32, u32, u32), Error> {
    let ds = btf.find(btf::KIND_DATASEC, BTF_MAPS).ok_or_else(|| Error::Btf("no .maps DATASEC".into()))?;
    for (var, _, _) in btf.get(ds).unwrap().secinfos() {
        if btf.name(var)? == name {
            let st = btf.skip_mods(btf.get(var).unwrap().size_type)?;
            if btf.get(st).map(Type::kind) != Some(btf::KIND_STRUCT) {
                return Err(Error::Btf(format!("BTF map {name} is not a struct")));
            }
            return Ok((ds, var, st));
        }
    }
    Err(Error::Btf(format!("BTF map {name} not in .maps")))
}

/// A replacement key / value type of `size` bytes: `int` for 4 (SK_STORAGE needs an int
/// key), `unsigned char[size]` otherwise.
fn sized_type(btf: &mut Btf, size: u32) -> u32 {
    if size == 4 {
        return btf.int_type("int", 4, true);
    }
    let byte = btf.int_type("unsigned char", 1, false);
    let index = btf.int_type("__ARRAY_SIZE_TYPE__", 4, false);
    btf.add_array(byte, index, size)
}

fn btf_map_override(obj: &mut Obj, c_name: &str, o: &MapOverride) -> Result<(), Error> {
    let btf = obj.btf.as_mut().ok_or_else(|| Error::Btf("BTF map without .BTF".into()))?;
    let (_, var, st) = btf_map_var(btf, c_name)?;
    // Work on a copy of the definition struct: generic definitions (aya's btf_maps) can share
    // one struct type between maps.
    let mut def = btf.get(st).unwrap().clone();
    let mut members = def.members();
    let mut set = |btf: &mut Btf, field: &str, v: u32, required: bool| -> Result<(), Error> {
        for m in members.iter_mut() {
            if btf.str_at(m.0)? == field {
                m.1 = btf.add_uint_field(v);
                return Ok(());
            }
        }
        if required && v != 0 {
            return Err(Error::Btf(format!("BTF map {c_name} has no {field} field to set to {v}")));
        }
        Ok(())
    };
    set(btf, "type", o.map_type, true)?;
    set(btf, "max_entries", o.max_entries, true)?;
    set(btf, "map_flags", o.flags, true)?;
    if o.key_size != 0 {
        set(btf, "key_size", o.key_size, false)?;
    }
    if o.value_size != 0 {
        set(btf, "value_size", o.value_size, false)?;
    }
    for (field, want) in [("key", o.key_size), ("value", o.value_size)] {
        if want == 0 {
            continue;
        }
        for m in members.iter_mut() {
            if btf.str_at(m.0)? != field {
                continue;
            }
            let ptr = btf.skip_mods(m.1)?;
            let target = btf.get(ptr).filter(|t| t.kind() == btf::KIND_PTR).map(|t| t.size_type);
            let target = target.ok_or_else(|| Error::Btf(format!("BTF map {c_name} {field} is not a pointer")))?;
            if btf.size_of(target)? != want {
                let t = sized_type(btf, want);
                m.1 = btf.add_ptr(t);
            }
        }
    }
    def.set_members(&members);
    let new_st = btf.add_type(def);
    let name_off = btf.add_string(&o.name);
    let v = btf.get_mut(var).unwrap();
    v.size_type = new_st;
    v.name_off = name_off;
    obj.btf_dirty = true;
    Ok(())
}

/// Moves a classic definition overridden to SK_STORAGE into `.maps` as
/// `struct { int (*type)[SK_STORAGE]; int (*map_flags)[flags]; int *key; V *value; }`.
fn legacy_to_btf_map(obj: &mut Obj, legacy_sec: usize, idx: usize, o: &MapOverride) -> Result<(), Error> {
    let off = obj.syms[idx].value as usize;
    let def = &obj.elf.sections[legacy_sec].data;
    if def.len() < off + LEGACY_DEF_FIELDS * 4 {
        return Err(Error::Elf("map definition out of range"));
    }
    let old_value = u32::from_le_bytes(def[off + 8..off + 12].try_into().unwrap());
    let value_size = if o.value_size != 0 { o.value_size } else { old_value };
    if o.key_size != 0 && o.key_size != 4 {
        return Err(Error::Plan(format!("SK_STORAGE map {} needs a 4-byte key", o.name)));
    }
    if value_size == 0 {
        return Err(Error::Plan(format!("SK_STORAGE map {} needs a value size", o.name)));
    }
    let c_name = obj.sym_name(&obj.syms[idx])?;
    rename_datasec_var(obj, LEGACY_MAPS, &c_name, None)?;
    let btf = obj.btf.as_mut().ok_or_else(|| Error::Btf("SK_STORAGE needs the object's BTF".into()))?;
    let ty = btf.add_uint_field(o.map_type);
    let flags = btf.add_uint_field(o.flags);
    let int = btf.int_type("int", 4, true);
    let key = btf.add_ptr(int);
    let vt = sized_type(btf, value_size);
    let value = btf.add_ptr(vt);
    let mut members = Vec::new();
    for (i, (name, t)) in [("type", ty), ("map_flags", flags), ("key", key), ("value", value)].into_iter().enumerate() {
        members.push((btf.add_string(name), t, (i * 64) as u32));
    }
    let mut st = Type { name_off: 0, info: Type::info(btf::KIND_STRUCT, 0, false), size_type: 32, extra: vec![] };
    st.set_members(&members);
    let st = btf.add_type(st);
    let var_name = btf.add_string(&o.name);
    let var = btf.add_type(Type {
        name_off: var_name,
        info: Type::info(btf::KIND_VAR, 0, false),
        size_type: st,
        extra: btf::VAR_GLOBAL.to_le_bytes().to_vec(),
    });

    let sec = match obj.elf.section_index(BTF_MAPS) {
        Some(s) => s,
        None => obj.elf.add_section(BTF_MAPS, elf::SHT_PROGBITS, elf::SHF_WRITE | elf::SHF_ALLOC, 8, Vec::new()),
    };
    let data = &mut obj.elf.sections[sec].data;
    while !data.len().is_multiple_of(8) {
        data.push(0);
    }
    let at = data.len() as u32;
    data.extend_from_slice(&[0u8; 32]);
    let total = data.len() as u32;

    let ds = match btf.find(btf::KIND_DATASEC, BTF_MAPS) {
        Some(d) => d,
        None => {
            let n = btf.add_string(BTF_MAPS);
            btf.add_type(Type {
                name_off: n,
                info: Type::info(btf::KIND_DATASEC, 0, false),
                size_type: 0,
                extra: vec![],
            })
        }
    };
    let dst = btf.get_mut(ds).unwrap();
    let mut entries = dst.secinfos();
    entries.push((var, at, 32));
    dst.set_members(&entries);
    dst.size_type = total;
    obj.btf_dirty = true;

    obj.rename_symbol(idx, &o.name);
    let s = &mut obj.syms[idx];
    s.shndx = sec as u16;
    s.value = at as u64;
    s.size = 32;
    s.info = (elf::STB_GLOBAL << 4) | elf::STT_OBJECT;
    Ok(())
}
