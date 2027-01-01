# B1 经 `native/core-ebpf/ext` 接入核心的集成计划

> 集成分支 `integrate/ebpf` 的工作计划（2026-12-30）。每条标「确认」（读过本仓库代码 / 上游源码）或
> 「推断」（依据结构、命名或文档推出，动手时复核）。上游基准：reF1nd/sing-box `reF1nd-testing-next`
> @8fcc403、reF1nd/sing-ebpf @c897f17c110c；接口以 `docs/engine-hooks.rs`（= 补丁 0001 的
> `crates/common/src/ext.rs` 原文）为准。

## 1. 现状

- 「确认」`native/core-ebpf/ext`（crate `concord-core-ebpf-ext`）是桩：`pub fn extensions()` 返回
  `Extensions::default()`，只 `use concord_core_ebpf as _`。它依赖 `concord-common`（路径
  `../../../crates/common`），所以被排除在 `native/core-ebpf` workspace 之外，只在 `cargo xtask build-core`
  准备好的核心源码树（`kite/core-ebpf/ext`）里编译；`bins/desktop` 在 feature `ebpf` 下
  `concord_common::ext::install(concord_core_ebpf_ext::extensions())`（补丁 0005）。
- 「确认」因此当前核心不会起 eBPF 数据面：没有注册 `type: ebpf` 工厂，profile 里的 `type: ebpf` listener
  走上游的 `unsupport proxy type` 报错。
- 「确认」B1 各 crate 都刻意不依赖核心（可在 `native/core-ebpf` workspace 里单独 `cargo test`；concordd
  也按路径依赖 `core-ebpf-config`），所以 ext 的每个扩展点在 B1 侧都有一份「纯数据」镜像：

| B1 crate（分支） | 本地镜像 / 入口 | 对应 ext 类型 |
|---|---|---|
| `core-ebpf-config`（b1a，已在集成分支） | `factory::ParseEnv<'a>`（同字段的借用版，另加 `network_manager`、`self_bypass` 两个布尔）+ `factory::parse_listener(name, raw, env) -> InboundSpec` | `ext::ParseEnv`、`ListenerFactory::parse` |
| `core-ebpf-selfbypass`（b1f） | `RawSock`、`SocketRole`、`SocketToken` 三个镜像类型 + `SelfBypassHook`（`created`/`released`，文档注明「核心 crate 成为依赖前先镜像」） | `ext::RawSock`、`SocketRole`、`SocketToken`、`SocketHook` |
| `core-ebpf-config::tools`（b1h） | `EbpfTools` trait（系统访问）+ `run_ebpf_tool(&[String], &mut dyn EbpfTools, stdout, stderr) -> i32`，`TOOL_NAME = "ebpf"` | `ext::ToolCommand`（`name()`、`run(Vec<OsString>) -> i32`） |
| `core-ebpf-runtime-core`（b1e，已在集成分支） | `lifecycle` / `start` / `cleanup` / `claim` / `ownership`：initialize/start/close 的步骤与回滚（纯逻辑，内核访问经 trait） | `ext::ExtensionListener`；`Extensions::on_exit`（`box_ebpf_cleanup.go`） |

## 2. 接法：B1 crate 保持核心无关，适配器全部放进 ext

决定（推断，理由见下）：**不让 B1 crate 改依赖 `concord-common`**，而是在 `ext/src/` 里写适配层，
B1 的镜像类型保留。理由：`concord-common` 只存在于准备好的核心树里；B1 crate 一旦依赖它，就不能再在
`native/core-ebpf` workspace 与沙箱里单测，concordd 也不能再按路径依赖 `core-ebpf-config`（确认：concordd
`Cargo.toml` 有 `core-ebpf-config = { path = "../core-ebpf/config" }`）。

「需改为经 ext 接入」的含义因此是：**trait 实现和注册只在 ext 里出现**；B1 crate 里不得再出现与 ext 同名、
被当成核心类型使用的定义。具体到每个 crate：

1. `core-ebpf-config::factory::ParseEnv`（确认是镜像，保留）：ext 写 `fn parse_env(env: &ext::ParseEnv,
   hooks_installed: bool, socket_hook_installed: bool) -> factory::ParseEnv<'_>`。`network_manager` 取
   「engine hooks 可用」——注意 0001 的 `ParseEnv` 不带这一项，解析时 `EngineHooks` 还没有（它在
   `ListenerDeps` 里，build 时才给），推断应恒为 `true`（concord 总有 engine），`self_bypass` 取
   `ext::installed().and_then(|e| e.socket_hook.as_ref()).is_some()`。
2. `core-ebpf-selfbypass` 的 `RawSock`/`SocketRole`/`SocketToken`（确认是镜像）：保留，ext 里
   `impl ext::SocketHook for SocketHookAdapter(Arc<SelfBypassHook>)`，角色转换用**穷举 `match`**
   （不写 `_ =>`），0001 增删角色时编译即失败。`SocketToken(u64)` 双向直转。
3. b1h `run_ebpf_tool`：ext 里 `struct EbpfTool; impl ext::ToolCommand { name() -> TOOL_NAME;
   run(args) }`，`run` 把 `Vec<OsString>` 转 `Vec<String>`（非 UTF-8 参数按 cobra 行为报
   `[ERROR] invalid argument` 退出 1，推断），锁住 `std::io::stdout()` / `stderr()` 调 `run_ebpf_tool`。
   `EbpfTools` 的真实实现（推断放 ext 或一个新的 `core-ebpf-tools` crate，倾向后者以便单测）：
   - `probe_kernel` → `wip/feat/b1h-probe` 的 `core-ebpf-probe`（真实 prober：bpf(2) 能力、rtnetlink、
     cgroup v2、6.6.0–6.6.46 LPM 检查），待 b1h 报告完成后随 b1h 合入；
   - `detect_cgroup2_root`、`reclaim_cgroup` → B1c（sing-ebpf `internal/core/cgroup_mount.go`、
     `cgroup_reclaim.go`）；b1f REMAINING.md 也建议 cgroup 挂载探测放 B1c 后复用（确认）；
   - `reclaim_redirect_routes` → `runtime-core` / B1b（`internal/core/redirect_route_reclaim.go`）；
   - `reclaim_shared_rewrite_localnet` → B1b（sing-ebpf `runtime/localnet_restore.go`）；
   - `cleanup_stale_tc_filters` → b1h `tc_cleanup::cleanup_stale_tc_filters`（已有，确认）。
   在这些未就绪前，`EbpfTools` 先只接 `probe_kernel` 与 `cleanup_stale_tc_filters`，其余返回上游同文的
   错误（推断：比不注册 `tools ebpf` 好，concordd 的诊断只用 `status --json`）。
4. 监听器：ext 里 `struct EbpfFactory; impl ext::ListenerFactory { type_name() -> "ebpf"; parse() ->
   factory::parse_listener(...) 包成 `Arc<dyn ListenerSpec>`; build() -> EbpfListener }`。
   `ListenerSpec::same_as` 比较归一化后的 `InboundSpec`（已派生 `Clone, Debug, PartialEq`，确认）；
   `dns_hijack()` 返回 spec 里的 listener 级 `dns-hijack`。`EbpfListener` 的 `initialize` / `start` /
   `close` 调 runtime-core 的 `lifecycle`（确认 runtime-core 有 initialize/start/close 的步骤化实现），
   内核动作经 B1b/B1c/B1f 的真实实现注入。
5. 退出钩子：`Extensions::on_exit` 放 `internal/ebpfcleanup::Retry`（runtime-core `cleanup.rs` 已移植
   registry，确认）——照 `box_ebpf_cleanup.go::retryRetainedEBPFResourcesOnClose`。
6. 诊断钩子（可选，0004）：`DiagnosticsHook { route() -> "ebpf"; snapshot(deep) }` 返回 b1h
   `runtime_diagnostics` 的 `EBPFRuntimeDiagnostics` JSON；定案 Q4 后主路径是 concordd 执行
   `tools ebpf status --json`，推断可以最后再接。
7. 根 crate `concord-core-ebpf`（`src/` 下是 r9 kited 库：args/cnx/steer/runner/worker 等）：G0
   protocol.md §14 已定逐个删除或改写（确认）。接线完成后 ext 不再 `use concord_core_ebpf as _`，改为
   依赖各 B1 crate；concordd 仍用根 crate 做清理（`Cargo.toml` 注释「cleanup only」，确认），删根 crate
   前要先把 concordd 那部分迁走（推断归 b3）。
   **已完成（r30，wip/feat/r30-c1-root-retire）**：删前确认无人依赖——ext 已不 `use concord_core_ebpf`，
   核心 `Cargo.lock`（0005）无 `concord-core-ebpf` / `core-ebpf-common`，concordd 只依赖 `core-ebpf-config`
   （b3 step 5 已迁走清理），唯一残留是 `concordd/src/fake6.rs` 以 `include_str!` 读 `common/src/lib.rs`
   的两个统计下标，改为本地常量。根 crate、`common/`、`ebpf/`、`build.rs` 删除，workspace 根改为虚拟
   manifest；release.yml 的 core / core-ebpf 作业与 emulator.yml 不再编旧对象（`core-ebpf.bpf.o`，模拟器
   的 `icmp_echo_reply.o` 等出自 `ebpf-progs/`，不受影响）。测试去向见 `native/concordd/tests/MIGRATION.md`。

ext 的 `Cargo.toml` 届时依赖：`concord-common`（核心）、`core-ebpf-config`、`core-ebpf-runtime-core`、
`core-ebpf-selfbypass`、`core-ebpf-probe`、`core-ebpf-abi`、`core-ebpf-asm`，以及 B1b/B1c/B1d 新 crate
（推断）。`concord-common` 的 `io` feature 门控 `build` 与 `ListenerDeps`，`concord-common` 默认 feature 就是 `io`，`bins/desktop` 也显式开了 `io`（确认），ext 按路径依赖即可。

## 3. 重复实现需先统一（集成前处理）

- 「确认」`asm`：`feat/b1-bpf-programs` 新建 crate `native/core-ebpf/asm`（insn 汇编器、self_bypass、
  process_tracker、probes、map_count），`wip/feat/b1f-selfbypass` 的 `selfbypass/src/asm.rs` 又实现了一份
  cilium `asm` 子集。合 b1f 时 selfbypass 改依赖 `core-ebpf-asm`，删本地 `asm.rs`/`programs.rs` 中重复的
  指令序列（程序名以 `core-ebpf-asm::program_name::ASM_PROGRAM_NAMES` 为准，确认）。
- 「确认」`kernel_compat` / cgroup 挂载探测：b1f wip 的 `kernel_compat.rs` 与 b1h-probe 的 `probe/src/cgroup.rs`
  功能重叠，b1f REMAINING.md 自己建议挪到共享 crate。推断：放进 `core-ebpf-probe`（只依赖 config + libc）。
- 「确认」裸 `bpf(2)`：b1f wip `sys.rs` 与 b1h-probe `probe/src/bpf.rs` 各有一份系统调用封装；推断统一到一处
  （新 `core-ebpf-sys` 或并入 probe）。

## 4. B1b / B1c / B1d 用户态接线清单

字母分工：B1b = TC 运行时、B1c = cgroup 运行时（b1f REMAINING.md「TC / cgroup runtime（B1b / B1c）」，确认）；
B1d = UDP / 入站连接与核心外挂点（ebpf-config §13 定案表把 Q1 shared bypass 流缓存记在 B1d，推断）。
下表「已有」列指已 push 分支里引用了该上游文件的 Rust 文件（`git grep` 上游文件名，确认）；「无」= 尚无移植。

### 4.1 B1b：TC（local socket_assign、shared socket_assign / packet_rewrite）

| 上游（sing-box protocol/ebpf） | sing-ebpf | 已有 | 接到 |
|---|---|---|---|
| `tc_runtime.go`、`tc_listener.go`、`tc_connection.go`、`tc_maintenance.go` | `runtime/tc_dataplane.go`、`tc_delivery*.go`、`tc_reconcile.go`、`tc_routing.go`、`tc_netlink.go`、`tc_netkit_linux.go`、`tc_namespace.go`、`tc_isolated_delivery.go`、`tc_health.go`、`tc_redirect_peer_probe.go`；`internal/core/tc*.go`、`tcx_order.go` | 无（b1g wip `udp.rs` 只引了 `tc_connection.go` 的 UDP 部分） | `EbpfListener::start` 第 n 步；local egress 额外挂 `concord6`（Q8 定案） |
| `shared_runtime.go`、`shared_rewrite*.go`（4 个） | `runtime/shared_rewrite_dataplane.go`、`localnet_restore.go`、`sysctl_lease.go`；`internal/core/shared_network_*.go` | 无 | shared 路径；`reclaim_shared_rewrite_localnet` 工具 |
| `interface_events.go`、`interface_reconcile.go`、`interface_retry.go`、`interface_topology.go`、`listener_netns.go` | `runtime/tc_topology.go`、`tc_udev.go` | 无 | `EngineHooks::subscribe_network_change`（`Engine::reset_network` 之后，ebpf-config §9，确认）；网卡事件需 rtnetlink 订阅（推断在 listener 内自建，不走核心） |
| `redirect_route.go`、`routing_helpers.go`、`ipv6.go` | `internal/core/redirect_route*.go`、`redirect_address.go` | `config/src/redirect.rs`（前缀选择，确认） | 路由安装 / 回收仍缺 |
| BPF 对象加载 | `internal/core/loader.go`、`program_name.go`、`kernel_name.go`、`link.go`、`map*.go` | `feat/b1-bpf-programs`：tc/shared/icmp/private_lookup `.o`，加载端 ELF 改写未做（交接七，确认） | 所有路径 |

### 4.2 B1c：cgroup（local cgroup 数据面）

| 上游 | sing-ebpf | 已有 | 接到 |
|---|---|---|---|
| `cgroup_packet_writer.go`、`cgroup_recovery.go` | `internal/core/cgroup_*.go`（attachment、backend、lifecycle、maps、mount、netd、netns、program、reclaim、recovery_store、runtime、socket、udp_reclaim、getpeername、network_state、policy_runtime） | `runtime-core/src/claim.rs` 引了 `cgroup_recovery.go`（确认）；b1f wip `cgroup_attach.rs`（self-bypass 用，未编译） | local `data_plane: cgroup`；`detect_cgroup2_root` / `reclaim_cgroup` 工具 |
| 16 个 cgroup 变体 `.o` | `internal/bpfgen` | `feat/b1-bpf-programs` 默认特性已编，16 变体未确认（交接七，确认） | 加载端 |

### 4.3 B1d：UDP、入站连接、核心外挂点

| 上游 | 已有 | 接到 ext |
|---|---|---|
| `inbound_connection.go`、`process_info_cache.go` | 无 | `ListenerDeps::handler`（`FlowHandler`）交流；进程信息只在 `EngineHooks::need_find_process()` 为真时取 |
| `udp_nat.go`、`udp_nat_cleanup.go`、`udp_client_state.go`、`udp_session_registry.go`、`udp_reply_socket_pool.go`、`udp_batch_scratch.go`、`listener.go` | b1g wip `config/src/udp.rs`（未编译，交接六.1） | 回包 socket 由扩展自建：它们不是核心创建的，不走 `SocketHook`，但需自行登记 self-bypass（推断） |
| `fakeip.go`、`fakeip_icmp_route.go` | `config/src/redirect.rs`、b1g wip `fakeip_icmp.rs` | FakeIP 段来自 `ParseEnv::fake_ip_v4/v6`（确认，替代 `dns/transport/fakeip/store_ebpf.go::FakeIPRanges`） |
| `counters.go`、`inline_map.go`、`maintenance_scheduler.go`、`warning_limiter.go`、`kernel_runtime_adapter.go` | b1h `events.rs`（10 秒限流未做，交接七） | 诊断 / 日志 |
| `common/dialer/ebpf_self_bypass_linux.go`、`common/listener/ebpf_self_bypass_linux.go`、`route/network_ebpf.go` | b1f `selfbypass`（DialAttempt、SocketRegistry，确认） | `SocketHook::created/released`（0003 覆盖出站、DNS、监听、TProxy 回包、ICMP，确认）。`listen_tcp` 持有 `Registered`、`SocketRole::Dns` 已删（DNS 上游与上游一样走 `Outbound`），均 b2-gaps 2026-12-30 定案 |
| `common/dialer/ebpf_outbound_port_linux.go`（出站端口预留：`ip_local_port_range` 奇数偏移 + Feistel 乱序、跳过 `ip_local_reserved_ports`，先独占后 `SO_REUSEADDR` 各 8 个端口；`EADDRNOTAVAIL` 时整次重拨 3+1 次） | b2-gaps `selfbypass/src/outbound_port.rs`（逐函数移植 + 6 个上游单测，确认）；`SelfBypassHook::{set_local_socket_assign, before_connect, redial_after}` | 0001 `SocketHook::before_connect` / `redial_after` + 0003 `Sockets::open_tcp` 调用、`connect_tcp` / `connect_endpoint` 重拨（定案 2026-12-30：补，见 docs/next-gaps/01）。接线：`SocketHookAdapter` 转发这两个方法；`EbpfListener::initialize` 在 `local` 启用且 `data_plane: socket_assign` 时 `set_local_socket_assign(true)`，`close` 时清零（sing-box `PrepareEBPFSelfBypass` / `route/network_ebpf.go::SetEBPFLocalSocketAssign`，推断时点） |
| `box_ebpf_cleanup.go`、`internal/ebpfcleanup/registry.go` | `runtime-core/src/cleanup.rs`（确认） | `Extensions::on_exit` |
| `include/ebpf.go::registerEBPFInbound` | — | `Extensions::listeners = vec![Arc::new(EbpfFactory)]` |
| `cmd/sing-box/cmd_tools_ebpf.go` | b1h `tools.rs`（确认） | `Extensions::tools` |
| `adapter/ebpf.go`、`daemon/started_service_ebpf.go`、`cmd/sing-box/cmd_api_ebpf.go` | b1h `runtime_diagnostics.rs`（确认） | 可选 `Extensions::diagnostics`（0004） |
| `testing/checksumoffload` | — | 不移植（交接三定案，确认） |

## 5. 0005 的 `Cargo.lock` 段怎么重生成

核心以 `cargo build --locked` 编译（`xtask/src/core.rs`，确认），所以 ext 的依赖图每变一次（ext 或根 crate
增减依赖、B1 crate 加 registry 依赖），0005 里的 `Cargo.lock` 段都要重生成，否则 release.yml core 作业报
`cannot update the lock file ... because --locked was passed`（run 52606948056 即因 b1a 给根 crate 加了
`core-ebpf-config` 而失败，确认）。步骤（2026-12-30 在 6a0849f 实际做过，确认）：

1. 浅取 `tools/core.lock` 的 `commit=` 到临时目录（`git fetch --depth 1 origin <commit>`）。
2. 把 `native/core-ebpf` 拷到 `kite/core-ebpf`，排除根下的 `target`、`ebpf`、`Cargo.lock`、`.gitignore`、`dist`
   （与 `xtask/src/core.rs::crate_files` 相同）。
3. 依名序 `git apply --whitespace=nowarn native/core-patches/*.patch`（Cargo.lock 只有 0005 改，确认）。
4. `cargo metadata --format-version 1`（只解析不编译，不占编译锁）更新 `Cargo.lock`。
5. 新 0005 = 原第一行说明 + 空行 + `git diff -- Cargo.lock` + 原补丁从 `diff --git a/Cargo.toml` 起的其余部分。
6. 在干净的 pinned 树上重放 0001–0005，`cargo metadata --locked --offline` 通过即可提交。

附带：release.yml core 作业的缓存 key 要列出核心会编译的所有 `native/core-ebpf/<crate>/**`（已加 config，
确认）；B1 crate 接入 ext 时同步加。`ebpf-progs/`（b1-bpf-programs 的 BPF workspace）不应拷进 `kite/`：
`crate_files` 目前只排除根下的 `ebpf`，推断要加 `ebpf-progs`，并在 `native/core-ebpf/Cargo.toml` 的
`exclude` 里加它。

## 6. 顺序

1. 合 b1g → b1h（含 b1h-probe）→ abi/BPF → b1f（统一 asm、bpf(2)、cgroup 探测）后，在集成分支上建 ext
   适配层：先只注册 `tools ebpf`（status / cleanup-tc）与 `on_exit`，重生成 0005，派 release.yml 验证核心
   能编、`concord tools ebpf status --json` 可跑（推断：sudo job 可加一步）。
2. 再接 listener 工厂的 `parse`（`type: ebpf` 不再报 unsupported），`build` 先返回启动即报
   「data plane not wired」的 listener（推断：比静默成功更符合「没有任何接管」的语义）。
3. B1b / B1c / B1d 各自成分支（在集成分支上开），逐项接入 `start` 的步骤；每接一块派一次 release.yml。
4. 最后 b3 接 concordd 侧（`ebpfdiag` 直接用 `core_ebpf_config::diagnostic::parse_probe_report`）。
