# cgroup 后端移植清单（A3，第十九轮）

基线：reF1nd/sing-box e04d310、reF1nd/sing-ebpf 57b271b（路径相对各仓库根）。
状态：✅ 已移植并单测；⬜ 未做。仓库零 Go，改核心只走 native/core-patches（本段未改核心）。

## 已做（wip/feat/r19-cgroup-backend）
| 编号 | 行为 | 上游 | Rust | 单测 |
|---|---|---|---|---|
| C12 | 停调度器：清 pending、取出后锁外 Stop，一次 | protocol/ebpf/cgroup_recovery.go:48-58 | config cgroup_network `CgroupRecoverySlot::stop_scheduler`、`ExpirySweeper::stop` | c12_stop_scheduler_clears_pending_and_stops_once |
| C13 | 无后端时 close 什么都不做（调度器也不停） | protocol/ebpf/lifecycle_close.go:109-112 | `close_cgroup_backend_owner` | c13_close_without_backend_is_a_no_op |
| C14 | 先停调度器再 backend.Close；已关不保留 | lifecycle_close.go:114-115 | 同上；ext `CgroupBackendResource` | c14_close_stops_the_scheduler_then_closes；ext c14_listener_close_stops_recovery_and_retries_open_backend |
| C15 | 仍开着则放回待下次重试；无错时报 "cgroup eBPF backend remained open after close" | lifecycle_close.go:119-125 | 同上 | c15_open_backend_is_kept_with_its_error |
| C16 | 已关但 Close 出错：返回错误、不保留 | lifecycle_close.go:115-126 | 同上 | c16_closed_backend_with_error_is_dropped |
| K10 | 发布后端（前段 245a5eb） | lifecycle_start.go:145, :279-286 | ext `publish_cgroup_backend` | k10_* |

决定（推断）：本构建 TC 的 disable/监听器/runtime 合为一个 hook，cgroup hook 插在 TC hook 之前（上游 :40 在 TC disable 之后、监听器之前）；`cgroupReleaseWait.Wait()`（:116）待释放读取器移植后补。

## 剩余（按依赖顺序，均 ⬜）
1. ✅ cgroup2 路径探测 M1–M8 已移植（config cgroup_mount.rs，cgroup_mount.go:18-121）。✅ PrepareCgroup 打开 cgroup 前的检查 R1–R9 已移植（tc cgroup_prepare.rs，cgroup_backend.go:152-213；容量检查顺序固定=决定）。⬜ 其余后端准备 `PrepareCgroup`（sing-ebpf internal/core/cgroup_backend.go:152-356）：cgroup2 路径探测 cgroup_mount.go:18-121（仓库 src/cgroup.rs 已有旧 `cgroup2_mount`，需对照 :71-113 补进程 cgroup 解析与 mountinfo 反转义 :115）；sk_storage 支持探测 :357。
2. ✅ 程序加载编排 P1–P13 已移植（tc cgroup_program.rs，cgroup_program.go:15-331：LoadPrograms、四级回退、validateCgroupProgramSet、disableUDPReleaseObserver、updateCgroupControl 值），内核侧在 `CgroupProgramOps` 后（aya 实现 ⬜）。原清单：对象变体选择 findCgroupObjectVariant :173（directTGID×mark×storage×coarse 共 16 个 .bpf.c，native/cgroup*.bpf.c 需逐个移植到 ebpf-progs）、coarse 时间回退 :196、程序集校验 :202-241、控制 map 写入 :288。
3. ✅ Attach / detachProgramsLocked / link 不可用判定 / legacy 回退 / getpeername 可选 / close 完成判定 T1–T9 已移植（tc cgroup_attach.rs，cgroup_attachment.go:41-155、:511-617），syscall 在 `CgroupAttachOps` 后；生产实现 TP1–TP4 tc cgroup_attach_prod.rs（特权 tp4 本机 6.12 过；netd 占位替换 cgroup_netd.go ⬜=决定按 replacePassThrough=false 拒绝）。⬜ 其余：bpf link 优先、legacy attach 回退（:89-177，含 close 完成判定 :44）、cgroup 文件锁与实例槽 :179-260、跨 netns 共享检测 :262-320、内核程序命名/槽位 :322-416、残留回收 detachOwnedCgroupPrograms :418-510、Attach :511-569、detachProgramsLocked :578。特权，本机 skip，CI dispatch。
4. 生命周期 cgroup_lifecycle.go:7-76（Close/IsClosed/RequiresRebuild）→ 实现 `CgroupNetworkBackend::close/is_closed`。
5. maps/abi/runtime/socket/netd/netns/reclaim/udp_reclaim（cgroup_maps.go 313、cgroup_abi.go 322、cgroup_runtime.go 482、cgroup_socket.go 507、cgroup_netd.go 425、cgroup_netns.go 121、cgroup_reclaim.go 80、cgroup_udp_reclaim.go 225 行）。
6. 恢复调度器本体 UDPRecoveryScheduler（sing-ebpf runtime/udp_recovery.go:269-720：New/Start/Stop/Enqueue/RequestSweep/ReaderFailed/RequestExpirySweep、截止堆 :443-455、fallback 循环 :476-540、事件驱动 :547-712）；入站侧 startCgroupRecoveryScheduler 门控已在 runtime-core claim.rs `CgroupRecovery`（cgroup_recovery.go:14-47，MaxIdle 30s :12）；QueueOverflow 计数进诊断（diagnostics_snapshot.go:252-255）。
7. 释放读取器 startCgroupUDPReleaseReader（lifecycle_start.go:464-490）与 cgroupReleaseWait。
8. ✅ 接线编排 D3（ext `start_cgroup_data_plane` / `register_cgroup_listeners_resource`：监听器→prepare→publish+注册→C11→LoadPrograms；cgroup hook 在 cgroup 监听器 hook 之前=定案③，单测 d3_*）；⬜ 生产 `CgroupDataPlaneStart` 实现与 executor 阶段去 not_wired。原：StartCgroupDataPlane（lifecycle_start.go:272-290）调 PrepareCgroup→LoadPrograms→Attach→initialize_cgroup_host_addresses→publish_cgroup_backend→register_cgroup_backend_resource；去掉 executor 中该阶段 not_wired；logCgroupRuntime :372。
9. route/network_ebpf.go 为 self-bypass 注册表（:14-89），与 cgroup 后端无直接依赖（已由 B1d/selfbypass 覆盖，推断）。

注：仓库现有 src/cgroup.rs（旧 kited 平面，connect4/6、sendmsg4/6 + BPF_F_ALLOW_MULTI）不是上游 CgroupBackend 的移植，不可直接复用其程序集；挂载与 mount 探测部分可参考。

## 第二十二轮（wip/feat/r19-cgroup-backend）
- ✅ 93171ac loader：IPv6 关时 `recvmsg6_mapped` / `getpeername6_mapped` 改名到规范段时，未选中的原生同名段改名为 `.kite.unselected.<idx>`（连同 .BTF.ext），修 rp_privileged（run 53005477873 绿）。
- ✅ PK1–PK13 tc cgroup_prepare_prod.rs：生产 `CgroupPrepareKernel`（statfs 校验、open、flock、stale 回收的 syscall、sk_storage / coarse / socket release / getpeername 探测、aya maps、policy 填充）、生产检查探测 `ProdCgroupPrepareProbes`、入口 `prepare_cgroup_backend`（→ `Arc<CgroupBackend<ProdCgroupRuntime>>`）。BPF_PROG_QUERY 改为先取数量（cilium link/query.go:64-110）。
- ✅ NR1–NR3 cgroup_netd.go:40-63、:288-334、:396-425 `restoreNetdOwnerForStaleProgram`（stale 回收时把 netd 的 pin 或 `sb_hook_allow` 换回去）。
- ~~决定（推断）：bypass-mark 内核探测（cgroup_mark_probe.go:22-110）未移植，非空 mark 策略按 Unsupported 拒绝；NetProxy 不配 bypass marks，不受影响。~~ 第二十五轮编码 2 已接上：生产探测跑 `SysMarkProbe`（PK12a–PK12c）。
- ✅ 1c4d3af ND1–ND6 Attach 时替换 netd 直通占位并在 detach 时恢复（cgroup_netd.go:98-270、:350-394），占用错误带 `id=N name=…`。
- ✅ 77293a4 S1–S8 tc cgroup_socket.rs：cgroup_socket.go 全部查询（LookupOriginal / TakeOriginal / RecoverUDPOriginal / DeleteUDPRecovery / RecoverConnectedUDPOriginal / ReserveUDPReplyRedirect / DeleteRedirect / SweepUDPRecovery）在 `CgroupBackend<ProdCgroupRuntime>` 上；a0fc974 真内核 map 特权用例。
- ✅ 0950eca CO1–CO3 tc 内置 cgroup 对象：`CORE_EBPF_TC_OBJ_DIR` 含 8 个变体（tgid×storage×coarse）时嵌入，`prepare_prod::built_in_cgroup_object(variant)`；release.yml core job 构建这 8 个。
- ✅ 66fbbfe E1–E4 ext cgroup_dataplane.rs：StartCgroupDataPlane（宿主 netns 监听器、PrepareCgroup、LoadPrograms）、AttachCgroupBackend、TCP 连接按 TakeOriginal 路由。决定（推断）：cgroup UDP 未移植，开 UDP 时该阶段拒绝启动。
- ✅ RR1–RR9 tc redirect_route.rs + ext SetupLocalRoutes：sing-ebpf redirect_route.go / redirect_route_conflict.go / redirect_route_reclaim.go 的 LocalRouteSet（按前缀的用户槽共享、最后一个用户删路由、失败保留重试）、ReclaimRedirectRoutes（initialize 阶段）、checkRedirectRouteConflict（前缀选择与加路由时都检查）。决定（推断）：ReconcileInterfaceRoutes 未移植（sing-box e04d310 不调用），只识别并清理别的实例留下的协议 83 接口路由。
- ⬜ ReclaimSharedRewriteLocalnet（runtime/localnet_restore.go:124）：initialize 在 local_cgroup 时也会调用，仍 not_wired——cgroup 端到端启动的下一个阻断点（属 shared rewrite 范围）。
- ⬜ cgroup UDP：inbound_connection.go:125-343 newCgroupPacket、恢复调度器（runtime/udp_recovery.go）、释放读取器（lifecycle_start.go:464-490）、cgroup_udp_reclaim.go。
- ⬜ bypass-mark 探测；cgroup_runtime.go 诊断。
