# b2：0003 / 0002 三个缺口的修法，与核心 4 crate 单测的 CI 登记方案

> 2026-12-30，对照代理（只读，未编译）。核心基准 concord @7305c41 + `native/core-patches` 0001–0004（在干净树上
> `git apply` 全部通过，确认）；上游 reF1nd/sing-box @8fcc403、reF1nd/sing-ebpf @c897f17c110c。
> 每条标「确认」/「推断」。所有修法只动补丁，不动 B1 crate 的公共接口（除非写明）。

## 缺口 1：`Sockets::listen_tcp` 关闭时不报 `released`

### 现状

- 「确认」0003 的 `Sockets::route`（`crates/net/src/sockets.rs`）取得 `socket_created(raw, role)` 的 token 后，只在
  路由失败时 `socket_released(token)`；成功时 token 随函数返回被丢弃，不报告。`listen_tcp` 以
  `SocketRole::Listener` 走 `route`，因此监听 socket 关闭时扩展收不到 `released`，违反 0001 的约定
  「`Listener` 角色以 `Registered` 持有、关闭时 drop 即 released」（`docs/engine-hooks.rs` 第 21–23、296–298 行）。
- 「确认」README TODO 写「`listen_tcp`, which has no caller outside tests」**不准确**：
  `crates/proxy/src/easytier/underlay.rs::Reach::listen` 调 `sockets.listen_tcp(local, shared, &bind_opts())`，
  由 `easytier/host.rs::Host::bind_tcp`（`VirtualTcpListenerFactory`）为 EasyTier 节点的直连 / 手动连接监听使用，
  结果存进 `easytier/sockets.rs::Listener { socket, over }`。其余调用都在测试（`sockets.rs` 测试、`easytier/tests.rs`）。
- 「确认」上游对照：sing-box 对 TCP 监听 socket **不做**自绕过注册；只有 UDP 监听 socket 注册，并在关闭前反注册
  （`common/listener/ebpf_self_bypass_linux.go::registerEBPFSelfBypassUDP` → sing-ebpf
  `socket_lifecycle.go::{RegisterListener, SocketCleanup}`，由 `listener_udp.go` 第 75、112 行调用、`addEBPFCleanup` 保存）。
  另：上游强调「在 bind 成功后再注册，ListenConfig 的 control 里注册无法回滚 bind 失败」（`RegisterPacketConn` 注释）。

### 修法（推荐 A：与 0003 已定的「监听 socket 都持有 `Registered`」一致）

1. `crates/common/src/outbound.rs`（目前不属于任何补丁，归入 0003）：
   `fn listen_tcp(&self, local, shared, opts) -> io::Result<(TcpListener, ext::Registered)>`；默认实现照旧返回 `Unsupported`。
2. `crates/net/src/sockets.rs`：把 `route` 拆成「保护 + 取 token」与「bind_route」两段，新增
   `fn route_kept(&self, socket, opts, dest, role) -> io::Result<ext::Registered>`（路由失败时 drop 即 released，
   成功时把 token 放进 `Registered` 返回）；`listen_tcp` 用它，返回 `(listener, registered)`。其余调用点继续用
   `route`（行为不变）。0001 需给 `Registered` 加 `pub fn from_token(Option<SocketToken>) -> Self`（或让
   `socket_created` 直接返回 `Registered` 的变体 `register_raw(raw, role)`，推断后者更干净：`#[cfg(unix)] pub fn
   register_raw(socket: RawSock, role) -> io::Result<Registered>`，`register_socket` 改为调用它）。
3. `crates/proxy/src/easytier/underlay.rs::Reach::listen` 返回二元组；`easytier/sockets.rs::Listener` 加字段
   `_registered: concord_common::ext::Registered`（声明在 `socket` 之后，字段按声明顺序 drop，release 略早于 fd
   关闭，与 0003 其余监听者的约定相同）；`easytier/host.rs::Host::bind_tcp` 组装时带上。
4. 测试：`sockets.rs` 测试里 6 处 `listen_tcp(...).unwrap()`（第 562、578、593、597、602、604 行）改成取 `.0`（第 861 行 `.err()` 不变）；`easytier/tests.rs` 第 301、373 行同；
   `crates/proxy/src/server/naive/tests/tcp.rs::listen_tcp` 是同名自由函数，不受影响（确认）。新增一个单测：
   装一个计数 `SocketHook`，`listen_tcp` 后 drop listener，`released` 被调用 1 次（0001 已有安装 / 卸载测试设施，推断可复用）。
5. 0003 README：TODO 那句改为「`listen_tcp`（EasyTier 节点监听）同样持有 `Registered`」；补丁表的文件列加
   `crates/common/src/outbound.rs`、`crates/proxy/src/easytier/{underlay,sockets,host}.rs`。

### 备选 B（照搬上游：TCP 监听不注册）

`listen_tcp` 不调用钩子（新增 `bind_route` 直调，跳过 `socket_created`），改动只在 `sockets.rs` 一处。但 0003 的其他
TCP 监听者（`inbound/bind.rs::bind_tcp`、`platform/listen.rs::listen_wildcard`、DNS TCP、controller、TUN redirect）都已按
「注册 + Registered」定案，B 会让同类 socket 两种处理，不推荐；若用户要「全部照上游」，应是另一个更大的决定（把所有 TCP
监听的注册都去掉），不在本缺口范围。

## 缺口 2：DNS 上游 socket 没有 `Dns` 角色

### 现状

- 「确认」concord 的 DNS 上游全部经 `crates/dns/src/dialer.rs` 的 `Connector`：TCP（DoT / DoH / TCP，`tcp_with` →
  `shared.sockets.connect_tcp(peer, &opts)`）、QUIC（`quic_socket` → `sockets.bind_udp`）、UDP（`udp` → `sockets.bind_udp`
  后 `connect`）；`opts` 来自 `Connector::opts()`（克隆 `shared.sock_opts`，`Via::Named` 时设 interface）。这些都在
  `Sockets::route` 里被标成 `SocketRole::Outbound`。NTP（`crates/engine/src/ntp.rs`）同样走 `bind_udp`。
- 「确认」**上游没有 DNS 角色这一概念**：sing-box 的 DNS transport 用普通 `dialer.DefaultDialer`，自绕过注册与出站完全
  相同（`common/dialer/ebpf_self_bypass_linux.go`）；sing-ebpf `SocketRegistry` 接口只有 `RegisterSocket(rawConn)`，没有角色。
- 「确认」本仓库唯一消费者 `core-ebpf-selfbypass::SelfBypassHook::created(&self, socket, _role)` **忽略角色**；`Dns` 只出现在
  其单测 `tests.rs:95`。runtime / 诊断里没有任何按角色分支的代码（`git grep SocketRole::Dns` 只有该测试）。

### 修法（推荐 A：删除 `SocketRole::Dns`）

依据原则 1/2：上游与 NetProxy 都没有区分 DNS 上游 socket，`Dns` 是 S0 草案自加的、没有行为的变体。
- 0001 `ext.rs` 与 `docs/engine-hooks.rs`：`SocketRole` 删去 `Dns`（剩 `Outbound / Listener / TransparentReply / Icmp`），
  `Outbound` 的文档改为「连接或数据报 socket，含 DNS 上游与 NTP」。
- `core-ebpf-selfbypass/src/lib.rs::SocketRole` 同步删变体；`tests.rs` 里 `created(8, SocketRole::Dns)` 改为 `Outbound`。
  ext 适配器的穷举 `match`（`docs/integration-ext-plan.md` §2 第 2 条）随之少一臂。
- 0003 README TODO 删掉「DNS upstream sockets come through `Sockets::route` as `Outbound` (no separate `Dns` role yet)」，
  README 「socket roles are …」那句改成 4 个。

### 备选 B（保留并真正标出 `Dns`）

若用户坚持保留角色（例如为诊断计数）：
1. `crates/common/src/outbound.rs::SockOpts` 加 `pub role: Option<ext::SocketRole>`（`#[derive(Default)]` 已有；22 处
   `SockOpts { .. }` 字面量里约一半带 `..Default::default()`，其余需逐个补字段，推断 10 处左右）。
2. `crates/dns/src/dialer.rs::Connector::opts()` 设 `role: Some(SocketRole::Dns)`。
3. `Sockets::route` 的 `Outbound` 调用点改为 `opts.role.unwrap_or(SocketRole::Outbound)`（`open_tcp`、`bind_udp`、
   `bind_udp_at`、`prepare_foreign`）。
工作量明显大于 A，且无行为收益，不推荐。

## 缺口 3：Strict 模式的 `need_find_process` 没算规则集 / 嵌套规则里的进程条件

### 现状

- 「确认」0002 `crates/engine/src/ext.rs::Hooks::need_find_process`：
  `Always → true`，`Off → false`，`Strict → self.rules().iter().any(|r| !r.disabled && reads_process(&r.kind))`，
  `reads_process(kind) = kind.starts_with("PROCESS-") || kind == "UID"`。只看**顶层**规则的类型名。
- 漏掉的（确认，读 concord 规则编译器）：
  1. `RULE-SET,<provider>,…` 且 provider 为 `classical`、内容含 `PROCESS-NAME` / `PROCESS-PATH` / `UID` 等：
     `crates/rules/src/ruleset/mod.rs::RuleSet::demands()` 对 `Body::Classical` 返回编译时记下的 `demands`（含 `process`）。
  2. 逻辑规则 `AND` / `OR` / `NOT` 内嵌的进程条件（`compile.rs::node_for_cond` 递归 `children_of`，`Cond::Uid` /
     `process(...)` 处置 `cx.demands.process = true`）。
  3. `SUB-RULE` 子规则表里的进程条件（`Node::SubRule`）。
- 「确认」concord 自身在 Strict 下是**惰性**查进程：`crates/tunnel/src/route.rs::decide` 对 Strict 不预查；求值碰到进程
  节点时 `rules/src/eval.rs::Ev::process` 返回 `Yield::Process`，再 `lookup_process`。所以核心内部没问题，问题只在暴露给
  扩展的 `need_find_process` 低报 → eBPF 入站不启动进程跟踪器、连接不带进程信息，规则集里的 `PROCESS-NAME` 永远匹配空进程。
- 「确认」上游对照 sing-box `route/router.go`：`NeedFindProcess() = findProcessLevel() != None`，
  `findProcessLevel = max(staticFindProcessLevel, ruleSetFindProcessLevel)`；静态部分在 `NewRouter` 用
  `route/rule_conds.go::hasRule`（**递归进 logical 规则**）+ `hasDNSRule` 判断；规则集部分由
  `updateRuleSetFindProcessLevel` 读每个 rule-set 的 `Metadata().ContainsProcessPathRule / ContainsProcessOwnerRule`，并在
  每个 rule-set 更新回调里重算（`router.go` 第 286、293 行）。eBPF 入站在 `lifecycle_start.go::startProcessTracker`
  （启动时一次）与 `tc_connection.go`（每连接）读 `router.NeedFindProcess()`。

### 修法（只改 0002 的 `crates/engine/src/ext.rs`）

concord 已有完全对应上游「静态 + 规则集」两级的现成接口：`concord_rules::RouteProgram::demands()`（`program.rs` 第 340 行，
pub）= 编译期 demands（含嵌套与子规则）合并每个被引用 rule-set **当前内容**的 demands（`handle.load().demands()`，规则集更新后
即时生效）。改为：

```rust
fn need_find_process(&self) -> bool {
    match self.live().find_process_mode {
        FindProcessMode::Always => true,
        FindProcessMode::Off => false,
        // sing-box route/router.go::NeedFindProcess: the rules' own process conditions (logical and
        // sub-rules included) and those of the rule sets they use, as loaded now.
        FindProcessMode::Strict => self
            .engine
            .upgrade()
            .and_then(|engine| engine.runtime())
            .is_some_and(|runtime| runtime.program.demands().process),
    }
}
```

- `Engine::runtime()` 是 `pub(crate)`（`engine.rs` 第 400 行），`Hooks` 在同 crate，可直接用（确认）；`Runtime::program` 是 pub
  字段（`crates/tunnel/src/runtime.rs` 第 41/63 行，确认）。`reads_process` 删除。
- 差异（推断，可接受）：`demands` 不区分规则是否被运行时禁用（concord 的 rule 启停），禁用的进程规则仍会让它返回 true（宁多查，
  不漏查；sing-box 没有规则启停）。concord 的 DNS 规则（`nameserver-policy` 等）不支持进程条件，故无 `hasDNSRule` 对应项（推断，
  动手时 `git grep PROCESS crates/dns` 复核）。
- 动态性：扩展在 `EngineEvent::RuleProviderUpdated` / `Reloaded` 后再读即可（0002 已发这两个事件，确认），与上游「规则集回调重算」等价；
  进程跟踪器仍只在启动时决定（上游同）。
- 测试（`crates/engine` 单测，经 CI）：Strict 下 ① 只有 `RULE-SET,p,DIRECT` 且 `p` 为 classical、含 `PROCESS-NAME,curl` → true；
  ② `AND,((PROCESS-NAME,curl),(DST-PORT,443)),DIRECT` → true；③ 只有 `DOMAIN-SUFFIX` → false；④ `p` 更新为不含进程的内容后 → false。

## 核心 4 crate 单测加入 release.yml `core` 作业（登记，不改 release.yml）

### 背景

- 「确认」0003 README TODO 第一条：`cargo test -p concord-common -p concord-config -p concord-engine` 未跑过；补丁动了
  `concord-inbound`（`bind.rs`、`listeners.rs`、`socks_udp.rs`）的测试代码，因此四个都要跑。沙箱规定核心 crate 不本地编。
- 「确认」上游自己的 CI（`concord/.github/workflows/ci.yaml` job `test`）就是 `ubuntu-latest` 上无特权的
  `cargo test --workspace --locked`，所以 x86_64 主机上可跑；`concord-tsnet` 的 build.rs 在没有 Go 时只告警跳过（`build.rs` 第 114–116 行，确认），
  与 core 作业「不装 Go」一致。
- 「确认」core 作业已有：`target/core-src`（pinned commit + 0001–0005，`xtask build-core --prepare`）、上游 `rust-toolchain.toml` 指定的
  toolchain（`rustup toolchain install "$ch" --target $TARGET`，主机 target 默认带上）、cmake / clang；交叉编译环境变量都按
  `aarch64_unknown_linux_musl` 键名设置，不影响主机构建。

### 要加的 yaml（放在 `core` 作业 `upload-artifact` 之后，保证测试失败时 core 产物仍已上传便于排查）

```yaml
      # native/core-patches touch these crates' code and tests (0001 common, 0002 config/engine,
      # 0003 engine/inbound/net/platform); upstream's own CI runs the same command unprivileged.
      # Host (x86_64) build, so it shares nothing with the musl cross build above.
      - name: Unit tests of the patched core crates (host)
        working-directory: target/core-src
        env:
          CARGO_TARGET_DIR: ${{ github.workspace }}/target/core-src/target-host
        run: |
          ch=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
          cargo +"$ch" test --locked -j2 \
            -p concord-common -p concord-config -p concord-engine -p concord-inbound \
            -p concord-net 2>&1 | tee "$RUNNER_TEMP/core-tests.log"
          test "${PIPESTATUS[0]}" -eq 0

      - name: Core test log
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: core-tests-log
          path: ${{ runner.temp }}/core-tests.log
```

并在同作业的 `actions/cache@v4` 的 `path` 里加一行 `target/core-src/target-host`（key 不变：它已经含 `tools/core.lock` 与
`native/core-patches/*.patch`）。

说明与取舍：
- 多加了 `-p concord-net`：0003 的主要改动 `Sockets::route` 与它的测试在 `crates/net`（确认），缺口 1 的新单测也在这里；不加就测不到。
  若严格只要「4 crate」，删掉这一行即可。
- `-j2`：GitHub runner 2 核（推断与 4 核皆可）。耗时推断 +20–30 分钟（`concord-engine` 的 dev-dependencies 拉进 quinn、rcgen、
  aws-lc-rs、concord-proxy/tun/mesh 测试特性）；完整 run 现约 19 分钟，core 作业本来就是关键路径。
- 若不想拉长关键路径（推断更好）：把同样的步骤放进一个新作业 `core-tests`（复制 core 的 checkout、toolchain、`--prepare`
  三步，不装 musl-cross 与 bpf 工具链），**不**列入 `build` 的 `needs`；release 不被它阻塞，但 run 的结论会显示它失败。
  这需要用户定（同时也影响「CI 只能手动 dispatch、同一失败 3 轮不过就停」的计数口径）。
- `--locked` 依赖 0005 的 `Cargo.lock` 段是最新的（integration-ext-plan §5）；ext 依赖图变动后先重生成 0005 再派 CI。
- 无特权；`#[ignore]` 的用例（上游 `tun_tests` 等需 root）不跑，与上游 ci.yaml 第 125 行一致。

登记位置建议：`native/core-patches/README.md` TODO 第一条改为「由 release.yml core 作业 `Unit tests of the patched core crates`
运行（登记于 docs/next-gaps/02-b2-patch-gaps.md，待负责 CI 的代理合入）」。
