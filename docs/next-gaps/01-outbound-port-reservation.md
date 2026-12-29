# 出站端口预留：NetProxy 对照与「补 0003 还是删」定案建议

> 2026-12-30，对照代理（只读代码，未编译）。基准：reF1nd/sing-box `reF1nd-testing-next` @8fcc403、
> NetProxy-Project/NetProxy main @dfa0788、concord @7305c41（`tools/core.lock`）+ `native/core-patches` 0001–0004。
> 每条标「确认」（读过源码）或「推断」。

## 结论（先读这里）

**建议：补，不删。** 理由一句话：NetProxy 自己不写这段逻辑，但它打包的 sing-box 核心带着，并且在 NetProxy
默认配置（`local.data_plane: socket_assign`）下自动生效；按原则 2「NetProxy 有的功能保留」，concord-kite 要在核心补丁里
补同样的扩展点。改动小：0001 给 `SocketHook` 加两个带默认实现的方法，0003 在 `Sockets::open_tcp` 与两个 connect 入口各加几行。

## 1. NetProxy 有没有

- 「确认」NetProxy 仓库自身（`src/`、`.github/`）没有任何端口预留代码：`git grep` `ip_local_port_range`、
  `ip_local_reserved_ports`、`SO_REUSEADDR`、`outbound port` 均无结果。
- 「确认」NetProxy 的核心是 reF1nd/sing-box：`.github/resources.json::singBox` = `{repo: reF1nd/sing-box,
  currentVersion: v1.15.0-beta.6-reF1nd.1, buildTags: [..., with_ebpf]}`；`src/netproxyd/go.mod` 第 21 行
  `replace github.com/sagernet/sing-box => github.com/reF1nd/sing-box v1.15.0-beta.6-reF1nd.1`；
  `.github/scripts/build-core.mjs` 用这些 tag 编 `./cmd/sing-box`（Android 只在 windows 目标去掉 `with_ebpf`）。
- 「确认」该 tag（e04d310ab，2026-12-27）里 `common/dialer/ebpf_outbound_port_linux.go` 与 8fcc403 **逐字相同**
  （`git diff v1.15.0-beta.6-reF1nd.1 8fcc403 -- common/dialer/ebpf_outbound_port_linux.go` 为空）。
- 「确认」启用条件只看「是否有本地 socket_assign」：`ebpf_outbound_port_linux.go::ebpfReservesOutboundPorts`
  读 `NetworkManager.EBPFLocalSocketAssign()`，后者由 `ebpf_self_bypass_linux.go::PrepareEBPFSelfBypass`
  （`box.go:261` 调用）在 `local` 启用且 `local.data_plane == "socket_assign"` 时置 true
  （`route/network_ebpf.go::SetEBPFLocalSocketAssign`）。没有任何配置开关。
- 「确认」NetProxy 默认 `src/defaults/inbound/android.json`：`ebpf.local = {enabled: true, data_plane: socket_assign}`。
  （该文件 `backend` 默认是 `tun`；用户切到 eBPF 后端时上述 local 配置即生效，端口预留随之打开。concord-kite 的
  新装默认就是这一 local 配置，见 handoff 原则 4。）
- 结论：NetProxy 用户在 eBPF + local socket_assign 下**一直在跑**这段逻辑 →「NetProxy 有」（推断的只是「NetProxy
  作者是否知情」，与定案无关）。

## 2. 上游怎么做（sing-box `common/dialer/`）

| 步骤 | 上游 文件::函数 | 要点 |
|---|---|---|
| 挂到 dialer | `default.go::NewDefault`（第 231 行）、`bind.go`（第 66 行，按接口重绑的 dialer） | 仅当 `networkManager != nil && !BindAddressNoPort && NetNs == ""`；按族判断：设置了 `inet4_bind_address` 就不给 tcp4 预留，`inet6` 同理（`reserve4/reserve6`） |
| control 回调 | `ebpf_outbound_port_linux.go::appendEBPFOutboundPortReservation` → `reserveEBPFOutboundPort` | 只处理 `tcp4` / `tcp6`，UDP、其他网络直接返回；在 connect 之前、socket 已创建时调用 |
| 选端口并 bind | `bindEBPFOutboundPort` | 两轮：先不开 `SO_REUSEADDR` 试 8 个端口（`ebpfOutboundPortAttempts`），再开 `SO_REUSEADDR` 试 8 个；`EADDRINUSE` / `EACCES` 换下一个，其他错误直接失败；首轮成功后补开 `SO_REUSEADDR`；全失败退回 `bind(fd, 0)` |
| 端口序列 | `outboundPortSequence::{next, refreshLocked}`、`readLocalPortRange`、`readReservedPorts` / `parseReservedPorts`、`portReserved` | 每分钟（`ebpfOutboundPortRefresh`）重读 `/proc/sys/net/ipv4/ip_local_port_range` 与 `ip_local_reserved_ports`；只取区间内的**奇数偏移**端口 `low + 2k + 1`（推断：内核 connect() 自动选口偏好偶数偏移，奇数留给 bind()，二者错开）；跳过保留端口；读 range 失败则序列为空 → 直接 `bind(fd,0)` |
| 随机排列 | `portPermutation::{newPortPermutation, at}` | 4 轮 Feistel 置换（密钥 `rand.Uint32()`），走完一轮换新密钥；循环走查保证 `< size` |
| 冲突重拨 | `ebpf_self_bypass_linux.go::dialWithSelfBypassRetry` + `ebpfOutboundPortCollided` | TCP 且 `errors.Is(err, EADDRNOTAVAIL)` 且预留启用时整次拨号重来，最多 3 次（`ebpfOutboundPortRetries`），之后再拨最后一次（共 4 次） |
| TFO 路径 | `dialSlowWithSelfBypass` | `tracker == nil && !ebpfReservesOutboundPorts` 时才走普通 slow-open；预留启用时 TFO 连接也经 control 预留（推断：重拨只覆盖非 TFO 分支，`slowOpenConn` 首写时的 EADDRNOTAVAIL 不重拨） |
| 上游单测 | `ebpf_outbound_port_linux_test.go` | `TestPortPermutationVisitsEveryNumberOnce`、`TestOutboundPortSequence`、`TestParseReservedPorts`、`TestOutboundPortsAreSharedOnceNoneIsFree`、`TestOutboundPortCollisionRetriesOnlyForSocketAssign`、`TestReservedPortIsSkippedByConnect` |

用途（上游注释原文意译，确认）：只在本地 socket 分配启用时预先 bind TCP 源端口，避免「被拦截的 socket」与「它对应的直连出站」
共用同一四元组，同时避免在临近耗尽的临时端口区间里让内核反复扫描。

## 3. concord 现状：没有扩展点能做这件事

- 「确认」concord 出站 TCP 全部经 `crates/net/src/sockets.rs`：`open_tcp`（建 socket → `route` → `configure_tcp`
  → nonblocking）后由 `connect_tcp` / `connect_endpoint` 用 tokio `TcpSocket::connect`（TFO 时 `fast_open::start`）连接。
- 「确认」0003 的 `Sockets::route` 在 `bind_route`（`SO_BINDTODEVICE` + mark）**之前**调用
  `ext::socket_created(raw, SocketRole::Outbound)`；同一个 `Outbound` 角色也用于 `bind_udp`、`bind_udp_at`、
  `prepare_foreign`。所以扩展在 `created` 里**分不清 TCP/UDP、拿不到族**，而且 `bind_udp` 之后核心自己还要
  `bind_within_family(any:0)`，扩展先 bind 会让它 `EINVAL`。→ 不能复用 `created`。
- 「确认」connect 失败后没有任何回到扩展的路径，「EADDRNOTAVAIL 重拨」无处可放。
- 「确认」concord `SockOpts`（`crates/common/src/outbound.rs`）没有 bind 地址、`IP_BIND_ADDRESS_NO_PORT`、netns
  字段，上游三个排除条件在 concord 里都恒为「不排除」（只剩「是 TCP」）。

## 4. 补法（建议写进 0001 / 0003，保持「无 eBPF 语义的通用扩展点」）

### 4.1 0001：`crates/common/src/ext.rs`（= `docs/engine-hooks.rs`）

```rust
pub trait SocketHook: Send + Sync + 'static {
    fn created(&self, socket: RawSock, role: SocketRole) -> io::Result<SocketToken>;
    fn released(&self, token: SocketToken);
    /// An outbound TCP socket after it is routed (interface, mark) and before it connects. A hook
    /// may bind its local port here; the default does nothing.
    fn before_connect(&self, _socket: RawSock, _ipv6: bool) -> io::Result<()> { Ok(()) }
    /// Whether a TCP connect that failed with `err` is dialed again on a new socket; the core
    /// redials at most `CONNECT_RETRIES` times, then once more.
    fn redial_after(&self, _err: &io::Error) -> bool { false }
}
pub const CONNECT_RETRIES: usize = 3;
pub fn before_connect(socket: RawSock, ipv6: bool) -> io::Result<()> { /* installed hook or Ok */ }
pub fn redial_after(err: &io::Error) -> bool { /* installed hook or false */ }
```

默认实现让 0001 的其他实现者（以及没装钩子的核心）行为不变；`docs/engine-hooks.rs` 同步。

### 4.2 0003：`crates/net/src/sockets.rs`

- `open_tcp`：在 `configure_tcp` 之后、`set_nonblocking` 之前加
  `concord_common::ext::before_connect(raw_socket_of(&socket).0, endpoint.is_ipv6())?;`
  （位置对应上游 control 回调：路由与 `SO_BINDTODEVICE` 已做、connect 未做）。`fast_open::start` 的重开闭包也走 `open_tcp`，自动覆盖。
- `connect_tcp` / `connect_endpoint`：把「open + connect」包成循环，上游 `dialWithSelfBypassRetry` 的形状：
  ```rust
  for _ in 0..ext::CONNECT_RETRIES {
      match self.connect_once(endpoint, opts).await {
          Err(err) if ext::redial_after(&err) => continue,
          other => return other,
      }
  }
  self.connect_once(endpoint, opts).await
  ```
  每轮新 socket 都重新 `route`（新 token），失败的 socket 被 drop；它的自绕过记录按 0003 现有约定随 socket 消失
  （SK_STORAGE；cookie 表靠满表回收）。
- 0003 的 README 表与 TODO 加一行说明这两个调用点。

### 4.3 扩展侧（`native/core-ebpf`）

- 新模块（推断放 `core-ebpf-selfbypass` 的 `outbound_port.rs`，纯逻辑可在 workspace 单测）：照
  `ebpf_outbound_port_linux.go` 逐函数移植 `outboundPortSequence`、`portPermutation`、`parseReservedPorts`、
  `bindEBPFOutboundPort`（bind 用 `libc::bind`，`/proc` 读取经 trait 以便测试），并迁移上面 6 个上游单测；
  `TestReservedPortIsSkippedByConnect` 需要真 socket，可普通权限跑。
- `SelfBypassHook` 增加 `local_socket_assign: AtomicBool`（照 `route/network_ebpf.go::SetEBPFLocalSocketAssign`），
  由 ext 的 `EbpfListener::initialize`（对应 `PrepareEBPFSelfBypass` 的时点）按 spec 置位、`close` 清零。
- ext 里 `impl SocketHook for SocketHookAdapter`：`before_connect` 在置位时调用 `bind_outbound_port`；
  `redial_after` = `置位 && err.raw_os_error() == Some(libc::EADDRNOTAVAIL)`（上游 `ebpfOutboundPortCollided`）。

### 4.4 工作量（推断）

0001 约 30 行 + engine-hooks 同步；0003 约 40 行（含重拨循环与一个 FakePlatform 单测：钩子返回 `redial_after=true`
时 connect 被重试 4 次）；扩展侧移植约 250 行 + 6 个单测。核心 4 crate 的单测须经 release.yml（见 02 文档的登记方案）。

## 5. 若用户仍选择删除

删除只需在 `docs/integration-ext-plan.md` §4.3 那一行写「不移植（原因）」并在 `native/concordd/tests/MIGRATION.md`
登记 6 个上游单测不迁移。但这与原则 2 冲突（NetProxy 实际运行该逻辑），本文不建议。
