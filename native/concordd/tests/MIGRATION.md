# 测试迁移映射（schema 6 / B3）

规则（AGENTS.md）：测试只迁移或增加，不删减；删掉的功能，其用例在新位置有同意图的用例，或在此写明去向。

## core-ebpf：selfbypass 汇编器并入 core-ebpf-asm（feat/asm-unify）

`native/core-ebpf/selfbypass/src/{asm,programs}.rs` 删除，`core-ebpf-asm` 成为唯一指令来源（只出 bpfel；selfbypass 的大端编码 `ByteOrder::Big` 随之删除）。`ProgramSpec::instructions()` 返回 `core_ebpf_asm::insn::Program`，`sys::load_program` 加载 `Program::to_bytes()`。

| 原用例（selfbypass） | 新位置 | 说明 |
|---|---|---|
| `programs_tests.rs::self_bypass_instructions_use_socket_cookie`（self_bypass_test.go::TestSelfBypassInstructionsUseSocketCookie） | `core-ebpf/asm/tests/selfbypass_programs.rs` 同名 | 断言改在汇编后的 `RawInsn` 上 |
| `programs_tests.rs::self_bypass_storage_instructions_publish_and_shadow`（TestSelfBypassStorageInstructionsPublishAndShadow） | 同上 同名 | 大端 `marshal` 能否编码的检查删除（只出 bpfel） |
| `programs_tests.rs::self_bypass_instructions_record_owner`（TestSelfBypassInstructionsRecordOwner） | 同上 同名 | `jne … "allow"` 改为断言跳转目标槽位即 `r0 = 1` |
| `programs_tests.rs::socket_addr_storage_mark_reads_the_socket_pointer_at_offset_64` | 同上 同名 | |
| `programs_tests.rs::socket_cookie_delete_skips_absent_maps` | 同上 同名 | |
| `programs_tests.rs::process_tracker_instructions_assemble`（process_tracker_test.go::TestProcessTrackerInstructions） | 同上 同名 | |
| `programs_tests.rs::process_tracker_uid_uses_classic_network_byte_order`（TestProcessTrackerUIDUsesClassicNetworkByteOrder） | 同上 同名 | 按操作码 0xdc（END/TO_BE）/ 0xd7（ISA v4 bswap）判定 |
| `programs_tests.rs::process_tracker_instructions_count_only_update_failures`（TestProcessTrackerInstructionsCountOnlyUpdateFailures） | 同上 同名 | |
| `programs_tests.rs::process_tracker_release_instructions_delete_each_map`（TestProcessTrackerReleaseInstructions） | 同上 同名 | |
| `programs_tests.rs::process_tracker_policy_branch_metadata_follows_default` | 同上 同名 | |
| `programs_tests.rs::cgroup_mark_probe_instructions_shape` | 同上 同名 | |
| `programs_tests.rs::program_spec_selects_the_upstream_builder` | `selfbypass/src/kernel.rs` `program_spec_tests` 同名 | 另补 storage_fd = -1 → `None` 一例 |
| `asm_parity_tests.rs::{self_bypass_programs_match, process_tracker_programs_match, probes_match}`（两套汇编器字节一致） | `asm/tests/selfbypass_programs.rs::programs_match_the_former_selfbypass_assembler_byte_for_byte` | 旧汇编器删除前把同样 32 组输入（另加 real.rs 两个 HaveProgramHelper 探测，共 34 行）的小端字节录成 `asm/tests/golden/selfbypass_programs.txt`，新用例逐字节比对 |
| —（新增） | `selfbypass/src/kernel.rs::metadata_and_stat_constants_match_the_programs` | selfbypass 用户态常量（metadata 位、stat 下标、sockaddr sk 偏移、policy_metadata）与 asm crate 一致 |
| `sys.rs::privileged_map_roundtrip_and_program_load`（`#[ignore]` + KITE_EBPF_PRIV=1） | 同处 | 改用 `core_ebpf_asm::self_bypass::create_instructions` 与 `insn::exit` |
| `asm.rs::labels_resolve_to_slot_offsets_across_lddw` | `asm/tests/selfbypass_programs.rs` 同名 | 同样的字节断言，改用 asm crate 构造器 |
| `asm.rs::missing_and_duplicate_symbols_fail` | `asm/src/insn.rs::label_errors` | 已有同意图用例（`AsmError::UnknownLabel` / `DuplicateLabel`） |
| `asm.rs::big_endian_swaps_register_nibbles_and_fields` 小端一半 | `asm/src/insn.rs::encodes_like_the_kernel`（`store_mem(RFP, -8, R0, DWord)` 同字节） | 大端一半删除：定案只出 bpfel（brief 二.3），大端编码随 `ByteOrder::Big` 删除 |
| `asm.rs::opcode_classification` | `asm/src/insn.rs::encodes_like_the_kernel`（`host_to_be` = 0xdc） | 其余断言针对 selfbypass `Insn` 的内省方法（`builtin` / `jump_op` / `alu_op` / `is_load_map_ptr`），该类型随 asm.rs 删除；迁移后的指令用例改在汇编结果 `RawInsn` 上判定 |
