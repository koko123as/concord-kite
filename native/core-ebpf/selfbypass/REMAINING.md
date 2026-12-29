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
- `bpf(2)` 部分只有 trait（`kernel`）与内存实现（`memory`）。

## 剩余

1. **真实 bpf 实现**：实现 `kernel::SelfBypassKernel` / `ProcessTrackerKernel` / `CgroupPrograms` 与各 map trait
   （aya 或裸 syscall）。要点：`sb_self_sockets` 为 `BPF_MAP_TYPE_HASH` 8/4 字节、`BPF_F_NO_PREALLOC`；
   `sb_self_store` 为 `SK_STORAGE`，需 BTF（key `int`、value `__u32`），用户态以 socket FD 为 key；
   `raiseMemlockLimit` 与 `explainBPFPermissionError` 的报错文案；`cgroupProgramLink` 的 BPF_LINK_CREATE →
   legacy attach 回退（`attachCgroupProgram` 允许单程序模式、`attachCgroupProgramShared` 不允许），
   legacy detach 失败要保留目标 FD（`CgroupLink::is_closed`）；`features.HaveProgramHelper(CGroupSockAddr,
   GetCurrentPidTgid)`；`kernelCurrentTGID`（raw tracepoint 跑一次，供 `procfs::self_bypass_owner_tgid`）；
   `DetectProcessCgroup2Path` / `DetectCgroup2Root`（cgroup_mount.go，建议放 B1c 的 cgroup crate 后在此复用）；
   `checkLPMTriePolicyCompatibility`（runtime-core 已有内核版本判断，接过来）；`populateUIDPolicyMap`。
2. **程序体（asm）**：`selfBypassCreateInstructions`、`selfBypassReleaseInstructions`、
   `socketCookieDeleteInstructions`、`selfBypassSocketAddrInstructions`、`selfBypassOwnerCheckInstructions`、
   `selfBypassStorageMarkInstructions`（`bpfSockAddrSocketOffset = 64`）、`processTrackerInstructions`、
   `processTrackerReleaseInstructions`、`processTrackerIncrementStatInstructions`，与 abi crate 的
   `ASM_PROGRAM_NAMES` 一起在加载端手拼；对应上游单测 `TestSelfBypassInstructions*`、
   `TestSelfBypassStorage*`（ABI 部分）、`TestProcessTrackerInstructions*` 随之迁移。
3. **特权集成测试**：`self_bypass_integration_test.go`、`process_tracker_integration_test.go`、
   `cgroup_mark_integration_test.go` 迁成 `#[ignore]` + `KITE_EBPF_PRIV=1`，在 release.yml sudo job 跑。
4. **接入调用方**：
   - TC / cgroup runtime（B1b / B1c）：建 map 用 `SelfBypass::prepared_map_fd`；每次加载 TC 对象前
     `begin_storage_selection`，代表对象加载成功 `activate_storage`，失败 `set_storage_fallback(reason)`；
     direct-TGID 代表对象加载成功 `verify_direct_cgroup`，失败 `fallback_direct_cgroup`（须在拦截程序挂载前）。
   - 生命周期（runtime-core `startSelfBypass` / `claimSelfBypass`）：`attach_cgroup(SelfBypassCgroupConfig)`，
     失败只记 Debug 并沿用 cookie 注册；关闭顺序里任一后端仍在就不 `close`。
   - 诊断（b1h）：`SelfBypassDiagnostics` / `BackendSelections` 序列化为 snake_case JSON（键名见各字段注释），
     进 `EBPFRuntimeDiagnostics.self_bypass`。
   - 核心 socket 钩子：`SelfBypassHook` 挂到补丁 0001 的 `ext::SocketHook`。
5. **类型合并（集成时）**：`cgroup_mark::MarkMatch` / `normalize_bypass_marks` 与 `process_tracker` 的
   `Decision` / `UidDecision` / `UidRange` / `UidLpmKey` / `normalize_uid_ranges` / `compile_uid_ranges` 与
   core-ebpf-config `policy` 合并为一份；`selection` 模块挪到共享 crate（tc / cgroup / shared runtime 也用）；
   `SocketRole` / `RawSock` / `SocketToken` 改为直接用核心 `concord_common::ext`。
6. **待确认的契约差异**：`docs/engine-hooks.rs` 的 `SocketHook::created(fd: RawFd, role)` 与 8 个 `SocketRole`
   （OutboundTcp / OutboundUdp / DnsUpstream / Listener / TproxyReply / Controller / Icmp / Other）和补丁
   0001 实际的 `created(RawSock, role)`、5 个角色（Outbound / Dns / Listener / TransparentReply / Icmp）不一致；
   本 crate 跟补丁。另外补丁 0001 的 `register_socket(...).map(drop)` 丢掉了 token，监听 socket 关闭时不会
   `released`，在 cookie 注销模式下只能靠 release 钩子或满表回收清理。
