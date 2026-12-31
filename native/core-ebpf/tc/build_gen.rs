// N3: the source of `$OUT_DIR/tc_objects.rs`, shared by build.rs (`include!`) and the unit tests
// (prepare_prod_tests.rs), so what the build script generates is tested without running it.

/// The TC objects the build embeds, by their file names in `CORE_EBPF_TC_OBJ_DIR` (what the CI's
/// ebpf-progs step writes: `tc.o`, `tc_storage.o` = `tc` with `tc-storage`, `private_lookup.o`).
pub const TC_OBJECT_FILES: [&str; 3] = ["tc.o", "tc_storage.o", "private_lookup.o"];

/// `tc_objects.rs`: `fn built_in()` over the objects copied into `$OUT_DIR` (8-byte aligned, as an
/// ELF parser may require; `include_bytes!` alone gives 1), or `None` when the build has none.
pub fn tc_objects_source(embedded: bool) -> String {
    if !embedded {
        return "pub(crate) fn built_in() -> Option<TcObjectBytes<'static>> {\n    None\n}\n".to_owned();
    }
    let mut s = String::from(
        "#[repr(C, align(8))]\nstruct Aligned<B: ?Sized>(B);\n\n\
         pub(crate) fn built_in() -> Option<TcObjectBytes<'static>> {\n",
    );
    for (var, file) in ["TC", "TC_STORAGE", "PRIVATE_LOOKUP"].iter().zip(TC_OBJECT_FILES) {
        s.push_str(&format!(
            "    static {var}: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{file}\")));\n"
        ));
    }
    s.push_str(
        "    Some(TcObjectBytes { tc: &TC.0, tc_storage: Some(&TC_STORAGE.0), private_lookup: Some(&PRIVATE_LOOKUP.0) })\n}\n",
    );
    s
}

/// B6 BL7: the shared packet-rewrite object (`BPFGen.LoadSharedNetwork`), embedded only when
/// `CORE_EBPF_TC_OBJ_DIR` also holds it (`shared_network.o` from ebpf-progs `--bin shared_network`).
#[allow(dead_code)]
pub const SHARED_NETWORK_OBJECT_FILE: &str = "shared_network.o";

/// `shared_network_object.rs`: `fn shared_network()` over the copied object (8-byte aligned), or
/// `None` when the build has none.
#[allow(dead_code)]
pub fn shared_network_object_source(embedded: bool) -> String {
    if !embedded {
        return "pub(crate) fn shared_network() -> Option<&'static [u8]> {\n    None\n}\n".to_owned();
    }
    format!(
        "#[repr(C, align(8))]\nstruct AlignedShared<B: ?Sized>(B);\n\n\
         pub(crate) fn shared_network() -> Option<&'static [u8]> {{\n    \
         static SHARED: &AlignedShared<[u8]> = &AlignedShared(*include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{SHARED_NETWORK_OBJECT_FILE}\")));\n    \
         Some(&SHARED.0)\n}}\n"
    )
}
