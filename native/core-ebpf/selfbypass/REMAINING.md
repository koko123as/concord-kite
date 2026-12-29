# core-ebpf-selfbypass：剩余工作

上游基准：sing-ebpf c897f17c110c `internal/core/self_bypass.go`、`process_tracker.go`、`internal/selection/model.go`；
sing-box reF1nd-testing-next 8fcc403 `common/dialer/ebpf_self_bypass_linux.go`、`common/listener/ebpf_self_bypass_linux.go`。

## 已完成（本 crate）

- `SelfBypass` 全部用户态逻辑：懒建 map、`AttachCgroup` 的 direct_tgid → sock_create(+storage) → sock_create
  cookie 重试 → connect/sendmsg(+release) → cookie 重试 → release-only 的选择与回退链、`selfBypassPath`
  诊断维度、socket-local storage 的发布（`beginStorageSelection` / `ActivateStorage`）与回退
  （`setStorageFallback` → `rollbackStorageProducerLocked`）、`fallbackDirectCgroup`、`Diagnostics`
  （含 `BackendSelections`）、注册时 storage 写入失败退回 cookie、map 满时回收已关 socket、
  `closeHooks` / `Close` 对失败的 legacy detach 保留重试。
- `ProcessTracker`：建 map、UID 决策编译、release 清理先挂、写入钩子在 cgroup v2 根上共享挂载、回滚、
  `LookupOwner` / `Stats` / `Close`。
- `selection` 模型、`error`（sing `E.Cause` / `E.Errors` 文案 `(a | b)`）、真实 `/proc` 与 `SO_COOKIE`（`procfs`）。
- `bpf(2)` 的 trait（`kernel`）、内存实现（`memory`）与真实实现（`real::SysKernel`，裸 syscall 在 `sys`）：
  `sb_self_sockets`/`sb_self_store`（手拼 BTF：`int`、`__u32`）/`sb_proc_owner`/`sb_proc_stats`/`sb_proc_uid`，
  `raiseMemlockLimit` 与 `explainBPFPermissionError`（`bpf_permission`），`cgroupProgramLink` 的
  BPF_LINK_CREATE → legacy attach 回退与失败 detach 保留目标（`cgroup_attach`，不含 netd 替换），
  `HaveProgramHelper` 以加载探测代替，`kernelCurrentTGID`（raw tracepoint + BPF_PROG_TEST_RUN），
  `DetectProcessCgroup2Path` / `DetectCgroup2Root` 与 `checkLPMTriePolicyCompatibility`（`kernel_compat`）。
- 程序体（`programs`，指令构造器在 `asm`）：`selfBypass{OwnerCheck,StorageMark,Create,Release,SocketAddr}Instructions`、
  `socketCookieDeleteInstructions`、`processTracker{,Release,IncrementStat}Instructions`；上游
  `TestSelfBypassInstructions*`、`TestSelfBypassStorageInstructionsPublishAndShadow`、`TestProcessTrackerInstructions*`、
  `TestProcessTrackerUIDUsesClassicNetworkByteOrder`、`TestProcessTrackerReleaseInstructions` 已迁移。
- 出站端口预留（`outbound_port`，sing-box `common/dialer/ebpf_outbound_port_linux.go` 逐函数）：`outboundPortSequence`
  （`next` / `refreshLocked`，`/proc` 读取经 `PortSource`）、`portPermutation`、`readLocalPortRange`、`readReservedPorts` /
  `parseReservedPorts` / `portReserved`、`bindEBPFOutboundPort`、`reserveEBPFOutboundPort`、`ebpfOutboundPortCollided`；
  `SelfBypassHook::{set_local_socket_assign, before_connect, redial_after}`。`ebpf_outbound_port_linux_test.go` 6 个用例
  全部迁到 `outbound_port_tests.rs`（同名 snake_case；`TestOutboundPortCollisionRetriesOnlyForSocketAssign` 的重拨循环
  在核心 0003 `sockets.rs::redialed`，此处以 `redial_after` + 同样次数复现，核心侧另有单测经 CI）。

## 剩余

1. **真实实现的验证范围**：`real` / `sys` 的特权用例（`#[ignore]` + `KITE_EBPF_PRIV=1`）已在 aarch64 Linux 6.12
   沙箱以 root 跑过（确认）；release.yml `core-ebpf` 作业新增两步（普通测试；`sudo` 只跑测试二进制的
   `--ignored --test-threads=1`），尚未派 CI（由主代理统一 dispatch）。该沙箱内核拒绝 raw tracepoint 程序
   （EINVAL，推断为未开 CONFIG_BPF_EVENTS），`kernelCurrentTGID` 在那里不可用，用例按上游改为跳过该断言；
   真机（Android）仍需确认 SK_STORAGE 手拼 BTF、`BPF_PROG_TEST_RUN`、`HaveProgramHelper` 探测与 SELinux。
   `cgroup_attach`、`bpf_permission`、`kernel_compat` 是 B1c cgroup runtime 也要用的通用件，集成时挪到共享 crate。
2. **`ASM_PROGRAM_NAMES`**：abi crate 的程序名表与 `kernel::program_name` 对齐（集成时）。
3. **特权集成测试**：`self_bypass_integration_test.go`（3 个）、`process_tracker_integration_test.go`（2 个）、
   `cgroup_mark_integration_test.go`（1 个）已迁成 `#[ignore]` + `KITE_EBPF_PRIV=1`（`priv_test_support` 共用辅助）。
   缩减：cgroup mark 用例上游后半段调用 `PrepareCgroup`（B1c 拦截后端，不在本 crate），这里改为对
   `prepare_cgroup_bypass_marks` 断言同样的先后顺序（有 mark 时探测失败即返回 Unsupported、无 mark 时不探测）；
   `PrepareCgroup` 那半段随 B1c 补回。上游环境变量 `SING_EBPF_TEST_CGROUP_MARK` 改名 `KITE_EBPF_TEST_CGROUP_MARK`。
4. **接入调用方**：
   - TC / cgroup runtime（B1b / B1c）：建 map 用 `SelfBypass::prepared_map_fd`；每次加载 TC 对象前
     `begin_storage_selection`，代表对象加载成功 `activate_storage`，失败 `set_storage_fallback(reason)`；
     direct-TGID 代表对象加载成功 `verify_direct_cgroup`，失败 `fallback_direct_cgroup`（须在拦截程序挂载前）。
   - 生命周期（runtime-core `startSelfBypass` / `claimSelfBypass`）：`attach_cgroup(SelfBypassCgroupConfig)`，
     失败只记 Debug 并沿用 cookie 注册；关闭顺序里任一后端仍在就不 `close`。
   - 诊断（b1h）：`SelfBypassDiagnostics` / `BackendSelections` 序列化为 snake_case JSON（键名见各字段注释），
     进 `EBPFRuntimeDiagnostics.self_bypass`。
   - 核心 socket 钩子：`SelfBypassHook` 挂到补丁 0001 的 `ext::SocketHook`（`created` / `released` / `before_connect` /
     `redial_after` 四个方法都转发）；eBPF listener 准备 self-bypass 时按 `local` + `socket_assign` 调
     `set_local_socket_assign`（出站端口预留 `outbound_port.rs`，sing-box `ebpf_outbound_port_linux.go`）。
5. **类型合并（集成时）**：`cgroup_mark::MarkMatch` / `normalize_bypass_marks` 与 `process_tracker` 的
   `Decision` / `UidDecision` / `UidRange` / `UidLpmKey` / `normalize_uid_ranges` / `compile_uid_ranges` 与
   core-ebpf-config `policy` 合并为一份；`selection` 模块挪到共享 crate（tc / cgroup / shared runtime 也用）；
   `SocketRole` / `RawSock` / `SocketToken` 改为直接用核心 `concord_common::ext`。
6. **契约差异（已定案，2026-12-30）**：socket 钩子按补丁 0001 定型（`created(RawSock, role)`，5 个角色
   Outbound / Listener / TransparentReply / Icmp；`Dns` 2026-12-30 删除，上游无此概念），`docs/engine-hooks.rs` 跟随补丁；0001 的 `register_socket`
   保留 token，监听 socket 关闭时 `released`。本 crate 的 `SocketRole` / `SelfBypassHook` 已与之一致。
7. **与 `native/core-ebpf/asm`（feat/b1-bpf-programs，`core-ebpf-asm`）重复**：
   - 重复点（确认，逐函数对照）：本 crate `asm.rs`（指令构造器 + `marshal`）≙ `core-ebpf-asm::insn`
     （`Program::assemble` / `to_bytes`）；`programs.rs` 的 `self_bypass_{owner_check,storage_mark,create,release,
     socket_addr}_instructions`、`socket_cookie_delete_instructions` ≙ `core_ebpf_asm::self_bypass::*`；
     `process_tracker_{,release_,increment_stat_}instructions`、`process_tracker_policy_metadata` ≙
     `core_ebpf_asm::process_tracker::*`；`real.rs` 内联的 kernel TGID 探测 ≙ `self_bypass::kernel_current_tgid_instructions`；
     新加的 `cgroup_mark_probe_instructions`（供 `real::SysMarkProbe`）≙ `core_ebpf_asm::probes::cgroup_mark_probe_instructions`。
     字节级交叉校验（scratch，未入库）结果见 b1f 交接报告。
   - 差异：本 crate 额外支持大端编码（`ByteOrder::Big`），asm crate 只出小端（与定案“只出 bpfel”一致）；
     asm crate 另有 map_count、netns 守卫、探测与 netd 占位程序。
   - 统一方案（推断，集成时做，不在本分支改 asm crate）：以 `core-ebpf-asm` 为唯一指令来源；本 crate 加
     `core-ebpf-asm` 路径依赖，删 `asm.rs` / `programs.rs`；`ProgramSpec::instructions()` 改为返回
     `core_ebpf_asm::insn::Program`，`sys::load_program` 改收 `Program::to_bytes()` 的字节；`programs_tests.rs`
     里上游迁移来的用例（`TestSelfBypassInstructions*`、`TestSelfBypassStorageInstructionsPublishAndShadow`、
     `TestProcessTrackerInstructions*`、`TestProcessTrackerUIDUsesClassicNetworkByteOrder`、
     `TestProcessTrackerReleaseInstructions`）中 asm crate 尚未覆盖的移到 asm crate，并登记 MIGRATION.md；
     大端编码随之删除（只出 bpfel）。程序名统一取 `core-ebpf-abi::tables::ASM_PROGRAM_NAMES`。
