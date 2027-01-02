# Concord TProxy 跨组件架构与契约

本文记录各组件的边界、文件布局、唯一事实源和实现约束，按改动领域查阅。仓库协作约定见 [AGENTS.md](AGENTS.md)。

## 系统边界

> S0 契约（目标结构）。eBPF 入站的字段与行为见 [docs/ebpf-config.md](docs/ebpf-config.md)，
> settings.ini schema 6 见 [docs/settings-schema-6.md](docs/settings-schema-6.md)，核心扩展点见
> [docs/engine-hooks.rs](docs/engine-hooks.rs)。G0 的 Q1–Q12 已定案（按 NetProxy，定案表见 ebpf-config §13）。
> 下文写的是 B1–B4 完成后的形态；main 上仍是 r9 的旧实现
> （顶层 `ebpf:` 段、`rules.rs`、`watch.rs` 等），由各分支替换。

运行时是两个常驻进程（同 NetProxy-Magisk 的 netproxyd + sing-box）：

| 进程 | 程序 | 职责 |
|---|---|---|
| concordd（`concordd serve`） | `bin/concordd`（`native/concordd`） | 面板 HTTP API、订阅 / Geo 自动更新、设置、配置生成（含 `kite-ebpf` listener 与 `kite-*` rule-providers）、核心启停、Wi-Fi 自动切换（按 NetProxy 语义只切出站模式）；执行 `concord tools ebpf status --json` 并经自己的 API 展示诊断 |
| concord 核心（`concord run`） | `bin/concord`（上游固定提交 + `native/core-patches`，静态） | 代理与分流；链接 `native/core-ebpf`，`type: ebpf` listener 就是 eBPF 入站（照 reF1nd sing-box `protocol/ebpf` + sing-ebpf），随 listener 生命周期建拆全部内核状态（BPF 程序 / map、私有 netns 与交付链路、重定向路由、fake6 dummy） |

- 耦合方式照 sing-box：eBPF 是核心的一种入站，不是核心外的组件。concordd 不执行 `ip` / `iptables` /
  `ip6tables` / `tc`，不碰路由、netfilter、cgroup、bpffs，不做核心崩溃后的清理，也不退避重启核心。
  停止服务由核心关闭清理当前入站的程序、Map、TC 挂载；concordd 只回收自己的临时文件（同 NetProxy）。
- 核心停止后只剩 concordd。核心被 SIGKILL 后的内核遗留由下一次核心启动时的回收处理（instance slot
  归属证明，照 sing-ebpf）。concordd 自己崩溃后不自动拉起（用户接受，同 netproxyd）。
- 没有 `concordd guard`、`concordd ebpf run`、kited 进程、`concordd service rules`、`watch.rs` 轮询。

```text
面板（panel/，Preact） → HTTP（127.0.0.1:WEB_PORT /cgi-bin/api） → concordd → concord 核心（Clash API；可选 GET /ebpf）
终端 / 模块管理器入口（customize.sh、service.sh、action.sh、uninstall.sh） → bin/concordd（命令组）
concordd → bin/concord tools ebpf status --json（只读预检；面板 eBPF 诊断的数据源）
concordd ← rtnetlink / nl80211 事件（只读，仅 Wi-Fi 策略开启时；判定实际出口后经 Clash API 切模式）
concord 核心 ─ listeners: [type: ebpf] → concord-core-ebpf-ext（local: cgroup / socket_assign；shared: socket_assign / packet_rewrite）
           ─ 扩展点补丁（listener 工厂、engine hooks、socket 注册、诊断、预检子命令、listener 级 dns-hijack）
concordd → bin/curl（所有下载，TLS 在 curl 里；`fetch.rs`）、bin/qjs（只跑覆写脚本）
```

- `bin/concordd`（Rust，`native/concordd`）是模块唯一的原生管理宿主：面板 HTTP API、核心启停、订阅 /
  Geo 自动更新（`concordd profile` / `concordd geo`）、设置（`concordd settings`）、配置生成
  （`concordd gen`）、模块 / 核心升级（`concordd update`）。终端、面板和模块管理器的入口最终都落到它。
- 数据面只有 eBPF，代码在 `native/core-ebpf`（核心经 `ext/`，crate `concord-core-ebpf-ext`，链接 config / runtime-core / tc / selfbypass / udp-nat 等 crate），逐文件对照 reF1nd/sing-box
  `reF1nd-testing-next`（`8fcc403`）的 `protocol/ebpf/*`、`route/network_ebpf.go`、
  `common/dialer/ebpf_self_bypass_linux.go`、`internal/ebpfcleanup`、`box_ebpf_cleanup.go` 与
  reF1nd/sing-ebpf（`c897f17c110c`）移植。内核对象名照 sing-ebpf 运行时分配；旧 kited 的 `kited_*`、
  tc handle `0x4b49`、`/sys/fs/bpf/kited` 不再出现，也不做清理（不跨重启；Q9 定案；r9 iptables
  遗留由 customize.sh 升级安装时一次删除，见 ebpf-config §10）。唯一有意保留的差异是
  `local.fake6`。iptables 数据面与全部 iptables 兜底已删除，不得加回。
- 核心（concord，mihomo 系，GPL-3.0-or-later）从源码构建：上游 concord-net/concord 在 `tools/core.lock`
  固定的提交，打上 `native/core-patches/*.patch`，`cargo xtask build-core` 编成静态 aarch64 musl
  （`CORE_FEATURES=ebpf`；不用 Go）。核心不 fork；补丁只加 eBPF 入站需要的通用扩展点，可跨多个 crate
  （计划见 `native/core-patches/README.md`）。
- concordd 执行核心一律经 `paths::Layout::core_cmd`（`bin/concord …` 或 `bin/gidrun bin/concord …`）。
- concordd 不内置 TLS：下载一律调用随包的 `bin/curl`；覆写脚本一律在随包 `bin/qjs` 上以 uid/gid 9999 运行。

### 与两个原版核心的分工（brief「一、3」）

| 方面 | 照 sing-box | 保持 concord |
|---|---|---|
| eBPF 入站字段、默认值、校验与报错 | ✔（字段名 kebab-case） | YAML 与 listener 位置 |
| 数据面、判决顺序、防回环、进程跟踪、UDP NAT、generation、生命周期、能力检查 | ✔ | — |
| 路由规则预匹配 | 算法与单测 ✔ | 作用于 concord 规则时恒为空前缀：出站模式等同 NetProxy 首条 `clash_mode: Direct` 规则，是屏障（Q1–Q3 定案）；提前绕过只靠入站自身的 bypass 选项 |
| DNS | 内核侧 dns_mode ✔ | 送进核心的 53 由 concord dns-hijack 应答（listener 级 dns-hijack 补丁） |
| 规则集 | 原位改 map、LIFO 回滚 ✔ | 来源是 concord rule-providers |
| 出站模式 rule / global / direct、重载模型 | — | ✔（global 不能覆盖提前绕过；direct 时运行时 dns-mode=off，同 NetProxy） |
| 诊断与预检 | 内容 / schema ✔、`tools ebpf status` 子命令 ✔ | 传输照 NetProxy：concordd 执行预检子命令并经自己的 API 给可读文本；核心 `GET /ebpf` 诊断钩子可选（Q4 定案） |

## 迁移状态（Shell → Rust）

目标与 NetProxy-Magisk 的 netproxyd 同构（只参考结构，不引入其代码或工具链）：全部用 Rust：最终 Shell 只剩模块管理器的四个入口（`customize.sh`、`service.sh`、`action.sh`、`uninstall.sh`，各一两行只调 `bin/concordd`）；迁完的脚本直接删除、不留过渡薄壳，调用方改为直接调 concordd 子命令。当前进度：

| 领域 | 现在 | 目标 |
|---|---|---|
| 配置生成 | `concordd gen`（`gen.rs` / `yaml.rs` / `json.rs`） | 已完成 |
| 设备路径 | `paths::Layout`（`paths.rs`） | 新代码必须经 Layout；旧代码逐步迁 |
| 模块 / 核心升级 | `concordd update`（`update.rs` / `fetch.rs` / `sha256.rs`）；`upgrade.sh` 已删，终端直接调 `bin/concordd update` | 已完成 |
| 代理组图标下载 | `fetch::icon`（`fetch.rs`），面板 `a=groupicon` 进程内调用；`fetchicon.sh` 已删 | 已完成 |
| 订阅管理 | `concordd profile`（`profile.rs`，下载在降权的 `profile-worker` 里）；`profiles.sh` 已删 | 已完成 |
| 核心启停 / 应用 / 回滚 / 诊断 | `concordd service ...`（`service.rs`）+ `supervisor.rs`（只拉起与 pidfd 接管，崩溃清理与退避重启删除）；`concord.sh` 已删，action.sh / service.sh / uninstall.sh / 面板 / 自动更新直接调 | 已完成 |
| 数据面 / 诊断 | r9：`concordd ebpf status / diag` + `concordd service rules up / down`（`rules.rs`、`watch.rs`）+ `apps.rs` 的 iptables 链；Shell 版已删 | eBPF 是核心的 `type: ebpf` listener；concordd 只生成配置，诊断执行 `concord tools ebpf status --json` 展示；`rules.rs`、`watch.rs`、`service rules`、旧 `wifidirect.rs` 删除，Wi-Fi 自动切换按 NetProxy 语义重写（B3） |
| 设置 | `concordd settings ini / migrate / list / default / schema`（`settings.rs`）；`settings.sh` 已删，`concordd install` 进程内迁移 settings.ini，`concordd ebpf` 直接读嵌入的保留地址段 | 已完成 |
| Geo 数据更新 | `concordd geo update [force]`（`geo.rs`，下载经 `fetch.rs`）；`geo.sh` 已删，面板 `a=geo_update` 和自动更新在进程内调用 | 已完成 |
| 面板后端启停 | `concordd web start / stop / restart / status`（`web.rs`）；`web.sh` 已删，`concordd boot` / `install` / `uninstall`、KernelSU 页面直接调 | 已完成 |
| 模块管理器入口 | `concordd install MODPATH [BOOTMODE]` / `boot` / `uninstall`（`module.rs`）；`customize.sh` 只剩架构检查、给 concordd 加执行位、把它的输出逐行交给 `ui_print`、失败时 `abort`；`service.sh`、`uninstall.sh`、`action.sh` 各一行调 concordd | 已完成 |
| 公共 Shell 函数 | 无：`scripts/lib.sh` 已删（日志、caller 记录、Clash API、状态锁、trim_log、tz_posix、alive 都在 concordd 的 `util` / `service` / `web` 里）；旧 CGI 的参考测试用 `tests/api/lib-r8-fix32.sh` | 已完成 |

保留为 Shell：`customize.sh`、`service.sh`、`uninstall.sh`、`action.sh`（模块管理器要求 Shell 入口；已压到只调 concordd，customize.sh 因被安装器 source、要用它的 `abort` / `set_perm` / `ui_print` 而多几行）。仓库里已没有其他设备侧 Shell。不迁：覆写脚本的 QuickJS、面板、核心。

### 开发与 CI 工具（不进模块）

同样只用 Rust：构建编排是 `cargo xtask`（参照 NetProxy 单一宿主 + 命令组的做法，一个 xtask 二进制按子命令分模块），测试替身在 `native/concordd/tests/common/`。迁移对照：

| 以前 | 现在 |
|---|---|
| `tools/build-panel.sh` | `cargo xtask build-panel [--no-install]`（`xtask/src/panel.rs`）：`npm ci`（`--no-install` 跳过）+ `npm run build`，产物进 `files/run/ui` |
| `tools/fetch-bins.sh` | `cargo xtask fetch-bins`（`xtask/src/bins.rs`）：按 `tools/bins.lock` 下载、核对两道 sha256，放进 `files/bin`（`OUT=目录` 另放） |
| `native/kited/build.sh` | 曾是 `cargo xtask build-kited`；随 kited 一起删除：eBPF 程序是 `native/core-ebpf/ebpf-progs`（aya-ebpf，nightly + bpf-linker），由 CI 编好经 `CORE_EBPF_TC_OBJ_DIR` 交给 core-ebpf-tc 嵌入（旧的 `build.rs` + `CORE_EBPF_BPF_OBJ` 随 r9 kited 库于 r30 退役） |
| `native/kited/tools/stackcheck.py` | `cargo xtask stackcheck 对象 [程序...]`（`xtask/src/stackcheck.rs`）：检查 eBPF 程序读未写过的栈字节（GKI 5.15 的验证器会拒绝）；CI 的 core / core-ebpf 任务经 `tools/bpf-objects-check.sh` 对 ebpf-progs 的全部对象（`--functions`）运行；self-bypass 金样的同样检查在 xtask 的单元测试里 |
| `tests/profile/server.py` | `doubles::subscription_server`（`tests/common/doubles.rs`） |
| `tests/panel/mock-controller.mjs` | `doubles::MockController`（含 websocket） |
| `tests/panel/mock-probe.py` | `doubles::mock_probe` |
| `tests/apk/mkapk.py` | `tests/common/apk.rs`（deflate 用 `miniz_oxide`） |
| `tests/gen/norm.py` | `tests/common/yaml.rs` |
| dataplane 测试写的 ip / iptables / ip6tables / tc / pidof 桩（kited 角色已随 kited 删除）、gen 测试的 sanitize 核心桩（`#!/bin/sh`） | `concord-stub` 的同名角色（`tests/common/stub.rs`） |

- xtask 必须在仓库根目录运行（`.cargo/config.toml` 的别名按当前目录找 `xtask/Cargo.toml`）；它有自己的 `Cargo.lock`、`rustfmt.toml`（与 concordd 相同，因为用 `#[path]` 引入 `native/concordd/src/sha256.rs`），没有第三方依赖。
- `concord-stub`：`native/concordd/Cargo.toml` 的 `[[bin]]`（`test = false`），随 `cargo test` 编译，CI 只把 `concordd` 放进模块。测试用 `common::stub(路径)` 软链它，按 argv[0] 选角色；`$STUB_DIR` 指定记录目录（缺省为链接所在 `bin/` 的上一级目录，不在 `bin/` 里时为链接自己的目录），调用按行追加到 `$STUB_DIR/calls`，预置应答（`ip.out.<参数>`、`tc.out.<参数>`、`*.S` 等）也从那里读；`STUB_NOISE=1` / `STUB_FAIL=扩展正则` 作用于 ip / iptables / ip6tables。角色的输出与被替换的脚本逐字节相同，golden 不重录。
- 测试专用依赖（dev-dependency）：`regex`、`miniz_oxide`（`=0.9.1`，纯 Rust，flate2 的 deflate 后端）；都不进发布二进制。
- 按场景的桩（api / daemon / service / panel_e2e / geo / lock 原来的 `#!/bin/sh`：service / ebpf 桩、pm、ksud、curl 包装、gidrun、ping、toybox nc、am、拷成 `bin/concord` 的 sleep）也是 concord-stub 的角色，用 `common::stub_with` 放置：复制一份 stub，`STUB_ROLE` 和设置（`STUB_DIR`、`STUB_DATA`、`STUB_CONCORDD`、`STUB_REAL_CURL` 等，即旧脚本里写死的路径）追加在文件尾（`CSTUBENV` 尾标），stub 从 `/proc/self/exe` 读回；设置随文件被 concordd 复制（profile worker 以空环境运行私有的 `bin/curl`）仍有效，且不传给 stub 运行的程序（exec 回 concordd、主机 curl）。
- 保持 Shell 的：dataplane 的 `v6fake.sh`（测 concordd 认得旧版 sh 看守），api 对照用的冻结 CGI（`tests/api/cgi-r8-fix29`）及它以 `sh` 调用的 `scripts/*.sh`、busybox 替身 `bbwrap`。
- 原来内联的 Python 假进程：service / daemon 的假核心是 concord-stub 的 `core-loader` 角色（记下调用后 exec 自己为 `concord-fake-core`，命令行里仍有核心参数，concordd 按 "concord" 认它），service 的控制器在同一进程里；占端口的监听器、dataplane 的控制器（原 `ctl.py`）、daemon 的探测入站（原 `probe.py`）、Geo / 图标下载源（原 `python3 -m http.server`）是测试进程里的线程（`tests/common/http.rs` 的 `serve_until_drop` / `static_files`）；api 的延迟基准（原 `BENCH_PY`）是 Rust 客户端。Python 只剩 Playwright 面板端到端和 api / daemon 的 JSON 语义比较断言。

## 文件布局

源码：

- `native/concordd/`：管理宿主。按领域分模块：`paths`（布局）、`api` + `http`（面板接口）、`profile`（订阅 / 配置存储与降权下载）、`gen` + `yaml` + `json`（配置生成）、`update` + `fetch` + `sha256`（模块 / 核心升级、经 `bin/curl` 下载）、`geo`（Geo 数据库更新）、`service`（核心启停、应用 / 重载 / 回滚、诊断、动作按钮，`concordd service`）、`web`（守护进程自身启停、`concordd web`）、`supervisor`（跟踪核心进程：记录退出原因，不清理、不重启）、`updater` + `timer`（自动更新调度）、`settings`（settings.def / settings.ini，`concordd settings`）、`module`（模块管理器入口：安装、开机、卸载）、`ebpf`（执行 `concord tools ebpf status --json` 并展示，`concordd ebpf status|diag`）、`wifi`（Wi-Fi 自动切换，按 NetProxy wifi-policy；名称由 B3 定）、`apps`（包名 → 各安卓用户 uid，`concordd apps`）、`apk`（应用图标与名称）、`exitip`（出口地址）、`fake6`、`util`（锁、受限子进程、日志）。
- `native/core-ebpf/`：eBPF 入站库（无根 package 的 workspace：config、probe、runtime-core、selfbypass、abi、asm、loader、tools、maps、udp-nat、tc；`ebpf-progs/` 是 bpfel 程序，独立 workspace；`ext/` 只在核心里编。r9 kited 库 `concord-core-ebpf` + `common/` + `ebpf/` 已于 r30 退役，见 `native/concordd/tests/MIGRATION.md`），逐文件对应 sing-box `protocol/ebpf` 与 sing-ebpf；核心经补丁以 `kite/core-ebpf` 链接并通过扩展点注册 `type: ebpf` 工厂。concordd 不再依赖它（r9 只为 `Ebpf::cleanup`，随崩溃清理删除）。`docs/ebpf-config.md` 写 listener 字段与行为。
- `files/scripts/`：只有数据文件（`settings.def`、`profile.default.yaml`、`override.mjs`），没有 Shell；四个入口脚本在仓库根目录（打包进模块目录）。
- `panel/`：面板源码，构建产物进 `files/run/ui`。
- `native/concordd/tests/`：concordd 的集成测试（cargo，跑构建出的二进制：设置、锁、静态检查、配置生成、订阅、Geo、启停、面板 API 契约、看守与时限、数据面、面板端到端），共用部分在 `tests/common/`（计数与断言、多调用桩 `concord-stub`、网络对端替身、测试 APK、YAML 比较）；`tests/`：它们的 golden 与 fixture，以及唯一的 Shell 测试 `tests/entries.sh`（模块管理器入口）；`native/*/src` 内为 Rust 单元测试。
- `tools/`：`bins.lock`（下载的第三方二进制 qjs / curl 的固定版本清单）、`core.lock`（核心的上游仓库、固定提交、版本名）。
- `native/core-patches/`：对核心的补丁集（`cargo xtask build-core` 按文件名顺序 `git apply`），`README.md` 写怎样改补丁、怎样升级上游提交。
- `xtask/`：构建与 CI 编排（`cargo xtask build-panel` / `fetch-bins` / `stackcheck`，见上「开发与 CI 工具」），只在开发机和 CI 上用。

设备（布局自 r8 起不变，本轮不迁移）：

- `/data/adb/modules/concord_tproxy/`：模块目录（`module.prop`、`service.sh`、`action.sh`、`uninstall.sh`）。
- `/data/adb/concord/`：程序与用户数据同处一个目录：
  - `bin/`（concordd、concord、curl、qjs、gidrun；核心是静态 ELF、直接执行，不再有 `lib/` 的 musl 加载器和运行库）、`scripts/`（数据文件）；
  - `settings.ini`、`profile.yaml`、`token`、`profiles/`、`override/`（用户数据）；
  - `run/`（运行状态、日志、生成的配置、缓存，可重建）。
- 所有这些路径只在 `native/concordd/src/paths.rs` 的 `Layout` 里推导；测试用 `CONCORD_DIR` 等环境变量注入临时目录。

## 唯一事实源

| 数据 | 事实源 | 说明 |
|---|---|---|
| 模块版本 | `module.prop`（`version` / `versionCode`）+ `update.json` | 发版时一起改，CI 校验 tag 一致 |
| 核心版本 | `bin/concord.tag`（面板升级过的核心另有 `bin/concord.user` 标记） | 默认版本是 `tools/core.lock` 的 `version`（`build-core` 和静态检查核对两者一致）；`concordd update core` 替换时写，回滚时恢复 `.bak` |
| 模块更新来源 | `module.prop` 的 `updateJson`（缺省 main 分支的 `update.json`） | `zipUrl` 与 `zipUrl.sha256` 一起下载核对；测试用 `UPDATE_JSON` 覆盖 |
| 核心更新来源 | 随模块（`tools/core.lock` + 补丁，CI 构建） | `concordd update core` 仍可读 GitHub Release `concord-net/concord`，但拒绝不是「aarch64 + 静态 + 带 eBPF」的资产（上游发布物都是动态链接、无 eBPF），面板已去掉升级核心按钮；测试用 `CORE_REPO` / `CORE_ASSET_RE` / `CONCORD_GITHUB_API` 覆盖 |
| 更新走哪条路 | `settings.ini` 的 `UPDATE_VIA_CORE`（默认 0） | 1 且核心运行时经核心入站 `127.0.0.1:PROBE_PORT`，否则直连（DoH 回退） |
| 设置定义 | `scripts/settings.def`（带 schema 版本） | 键、默认值、校验、保留地址段、迁移的 schema；concordd 编译时嵌入；`files/settings.ini` 由 `concordd settings ini` 生成，已安装的由 `concordd settings migrate` 升级（只补缺的键和按 schema 的旧改名，不动用户值） |
| 设置值 | `/data/adb/concord/settings.ini` | concordd 按「同名键取第一个」读取；面板通过 API 写入（整行替换） |
| 订阅 / 配置 | `profiles/<id>/`（`meta`、`url`、`config.yaml`、`rules`、`script.js` / `script_url`），当前配置 `profiles/current`，顺序 `profiles/order` | 只由 `profile.rs` 写；`meta` 是 key=value，不被 source |
| 覆写选项 | `override/options`（LOG_LEVEL / IPV6 / SNIFFER）、`override/rules` | |
| 核心运行的配置 | `run/profile.gen.yaml` | 由 `concordd gen` 生成，可重建；`run/profile.good.yaml` 是核心最后接受的一份 |
| 订阅节点（nodes 模式） | `run/providers/sub.yaml` | 由生成器从 `profiles/<id>/config.yaml` 派生 |
| 被跳过的节点 | `run/skipped.txt` | 生成器写，面板读 |
| 运行状态 | `run/*.pid`、`run/api.lock`、`run/last_error`、`run/service.log` | 状态锁见下 |
| 实时核心状态 | 核心 Clash API（127.0.0.1:CONTROLLER_PORT） | 策略组选择、连接、流量 |

## 配置生成（`concordd gen OUT`）

- 输入选择：没有配置 → r7 行为（`profile.yaml` / `SUB_URL`）；当前配置 `mode=full` → 订阅自己的完整配置；否则 nodes 模式（模板 + 订阅作 file provider）。
- YAML 按数据解析（saphyr-parser 事件 + `yaml.rs`）：YAML 1.2 core schema 标量、不转日期、锚点 / 别名（展开总量有上限）、合并键 `<<`（显式键优先、多个来源先到先得）、重复键后者覆盖、BOM / CRLF、只允许一个文档。
- 输出是 JSON（YAML 1.2 子集），格式同 `JSON.stringify(v, null, 2)`，第一行是生成说明注释。
- 不可解析节点用一次性核心找出并剔除（`run/sanitize.cache` 按节点内容缓存）；覆写脚本在 QuickJS 上以 JSON 收发，uid/gid 9999、15 秒、128 MB。
- 给用户看的消息写 stderr（`WARN: ` / `INFO: ` / `ERROR: `），`concordd service` 原样展示；改动措辞需同步 `tests/gen/golden/*.err`。

## 订阅 / 配置存储（`concordd profile ...`）

- 命令与原 `profiles.sh` 相同（`list`、`add-url NAME MODE`、`add-yaml NAME MODE`、`update ID`、`update-all`、`delete`、`select`、`set ID name|mode|interval V`、`set-url`、`get-*` / `put-*`、`rules` / `put-rules`、`groups`、`migrate`），stdin / stdout / 退出码与错误文案不变，只有下载失败的原因改成 curl 原因文案（`tests/profile.sh` 的 golden 由旧实现录制，改动处见 CHANGELOG）。面板 API 和自动更新在进程内调用 `profile::run`，持状态锁；终端直接调不拿锁（同旧脚本）。
- 下载（订阅、远程覆写脚本）在 `concordd profile-worker` 里进行：它是本二进制和 `bin/curl` 在 `/dev` 下的私有副本（`/data/adb` 对非 root 不可进入），启动前降权（原始系统调用 setgroups + setresgid + setresuid，并确认回不到 root）：直连用 uid 9999 / gid 3005（核心的 gid，TProxy 规则放行），附加组 3003（inet）；经核心那次用 gid 9999。worker 读 curl 的 stdout，最多 20 MB（脚本 4 MB），去 BOM / CR、检查是不是 Clash 配置、只取 `subscription-userinfo`、`profile-update-interval`、`content-disposition` 三个头；守护进程只把检查过的字节放到位。非 root 运行时拒绝下载（测试用 `PROFILE_NO_DROP=1`）。
- 路线：先直连（DoH、CA 校验；`SUB_TLS_VERIFY=0` 时 curl `--insecure`），失败且核心在运行时再经核心试一次；内容被拒（不是配置、超大）不再重试。时限：每次 curl 自己的连接 / 总时长（`PROFILE_CT` / `PROFILE_MT`，默认 15 / 120 秒），一次下载任务 `CONCORDD_LIMIT_DOWNLOAD`（180 秒），`update-all` 整体 `CONCORDD_LIMIT_UPDATE_ALL`（300 秒，到点后剩下的报告未更新）。
- 不再用 busybox wget 和一次性核心下载（原 fix14 / fix16 的回退）。

## 模块 / 核心升级（`concordd update check|module|core [auto|release|alpha]`）

- 面板 `a=update` 在进程内调用 `update.rs`，终端直接运行 `bin/concordd update`；输出：check 为 JSON `{"module":{…},"core":{…}}`，每部分是 `{installed, latest, available}` 或 `{error, detail}`；升级为一行 `OK 消息` / `ERROR 消息`（退出码 0 / 1）。面板的升级（POST `a=update&op=module`）是后台任务：立即回 202 `{"ok":true,"state":"running"}`，由独立会话的 `concordd update module-job` 下载、校验并调用模块管理器安装（检查与下载不持状态锁；校验通过后由该进程自己取状态锁（最多等 120 秒，进度 step `lock`）并持有到安装器结束，经 `CONCORD_LOCKED` 传给 customize.sh，其 `service stop` / `service start` 在锁下运行而不再等锁，stop 与 start 之间没有别的命令能插入；持锁者是任务进程而非面板后台，`concordd install` 的 `web restart` 不会结束它），步骤与结果写入 `run/upgrade.json`，面板用 GET `a=update&op=progress` 读取（`{"state":"idle"|"running"|"ok"|"error","step","message",…}`），后台重启后仍可读到结果。
- check：两部分并行，每次连接 8 秒、每部分 20 秒（`CHECK_CT` / `CHECK_MT`）、不重试，整体不超过 `CONCORDD_LIMIT_CHECK`；不拿状态锁；接口总是 200，失败写 `service.log`（`upgrade: check failed: …`）。
- 代理组图标（`a=groupicon`）也经 `fetch::icon`：5 / 10 秒、不重试、最大 1 MB，核心运行时先 root 直连（走核心）再以核心 gid 直连，缓存在 `run/groupicons`。
- 下载一律经 `fetch.rs` 调 `bin/curl`（gidrun、CA、DoH 回退、`curl_why` 文案、统一 deadline）；经核心时用 `-x 127.0.0.1:PROBE_PORT`，凭据写 0600 的 `-K` 文件，不上命令行。
- module：严格核对 `zipUrl.sha256`、确认 zip 含 `module.prop`，再用 ksud / apd / magisk 安装（重启生效）。core：核对 `SHA256SUMS`、试跑 `--version`，替换后核心起不来就回滚。两者持状态锁。

## Geo 数据更新（`concordd geo update [force]`）

- 只更新 `run/` 里已有的数据库（`Country.mmdb`、`GeoSite.dat`、`GeoIP.dat`、`geoip.metadb`），来源是 MetaCubeX meta-rules-dat 的 latest release（`GEO_BASE_URL` 可覆盖），每个文件连同 `.sha256sum` 一起下载；校验不符不替换，与现有文件相同不动，替换用同目录 rename。有更新时 `concordd service reload` 让运行中的核心重读。
- 输出一行 `OK 消息` / `ERROR 消息`（退出码 0 / 1），文案与旧 `geo.sh` 相同（`tests/geo/golden.txt` 由旧脚本录制）。不带 force 时只在 `GEO_AUTO_UPDATE=1` 且距 `run/geo.stamp` 超过 `GEO_UPDATE_HOURS`（6–168，默认 24）时运行；全部成功才写 stamp。
- 下载经 `fetch.rs`（与升级相同的 curl 规则：gidrun、CA、DoH 回退、curl 原因文案），数据库最大 64 MB、校验文件 4 KB，所有下载共用一个 deadline（`CONCORDD_LIMIT_DOWNLOAD`，180 秒）。
- 锁：面板 `a=geo_update` 和自动更新在持状态锁时进程内调用（面板到时返回 504「更新 Geo 数据超时」并写 service.log）；终端运行时自己拿锁（force 最多等 120 秒，自动只试一次，忙时 `ERROR busy` 退出码 75；`CONCORD_LOCKED` 指向活着的持锁者时不再拿）。

## 核心启停（`concordd service ...`）

- 命令与旧 `concord.sh` 相同：`start`、`stop`、`restart`、`status`、`apply`、`reload`、`rollback TS`、`revisions`、`token`、`panel`、`diag`、`web ...`，另加 `action`（模块管理器的动作按钮，原 action.sh 的逻辑）。stdout、退出码、service.log 行、写的文件与旧脚本一致：`tests/service.sh` 用假核心（python：TProxy 监听 + 控制器）跑 40 多个用例，golden 由旧 `concord.sh` / `action.sh` 录制；只有用法提示、caller 行的命令名（`concordd service X`）和提示里的命令改了。
- start / stop / restart / apply / reload / rollback 持状态锁（同原 lib.sh take_lock：最多等 120 秒，持锁者导出 `CONCORD_LOCKED`，子进程继承），并在 service.log 记 caller 行（`CONCORD_CALLER` 与两级父进程）。
- 面板、看守调用方和自动更新以子进程运行 `concordd service ...`（`util::run_service`），保留按操作的时限和整组 SIGKILL；测试用 `CONCORDD_SERVICE_CMD` 换成桩。
- 与核心控制器通信改为进程内 HTTP（`service::clash`，127.0.0.1，Bearer 令牌，连接 5 秒、整体 `API_MAX_TIME` 60 秒），不再经 `bin/curl`；Wi-Fi 策略的 `PATCH /configs` 切模式与 `GET /configs` 回读也用它（网络切换时的连接 / DNS 缓存重置已移进核心）。
- 数据面在核心里（`type: ebpf` listener）；`concordd ebpf status|diag` 以子进程调用（`util::run_ebpf`），执行预检子命令、只读；测试用 `CONCORDD_EBPF_CMD` 换成桩。`service start` 前的预检调 `concord tools ebpf status --json`。没有 `service rules`。

## eBPF 入站（核心内，`type: ebpf` listener）

- 配置：concordd `gen` 写 `listeners:` 里 name 固定 `kite-ebpf` 的 `type: ebpf`（字段见
  `docs/ebpf-config.md`），以及 `kite-bypass`（RESERVED4 / RESERVED6 / DNS_UPSTREAMS）、`kite-cn`
  （EBPF_BYPASS_CN=1，从 Country.mmdb 抽 CN 网段）两个 rule-providers。订阅自带的 listeners 与顶层
  `ebpf:` 丢弃。两路显式投影 `data-plane: socket_assign`；禁用的一路只写 `enabled: false`（同 NetProxy）。
  新装默认照 NetProxy `src/defaults/inbound/android.json`：local 开、shared 关（保存 `dns-mode: hijack`、
  `interface: [wlan2]`）、local `respect_policy`、两路 IPv6 / 私有地址绕过 / `kite-cn`（Q10 定案）。
- uid：`用户ID:包名` 与不带用户 ID 的包名（展开到每个用户）都由 concordd 在启动 / reload 时解析成
  `include-uid` / `exclude-uid`，空白名单写 `exclude-uid-range: ["0:4294967294"]`；`ROOT_POLICY`
  （default / include / exclude，新装 include）只投影本机 UID 0；仅 shared 时不查 UID；不热刷新（同 NetProxy「分应用」）。
- 出站模式：实际模式为 `direct` 时启用路径的 dns-mode 运行时投影为 `off`（不改保存的偏好）；DNS 参数变化
  才重新生成并重载，否则只经 API 切模式并回读；API 失败不重载兜底（NetProxy「出站模式与网络策略」）。
- Wi-Fi 自动切换（NetProxy `docs/guide/wifi-policy.md`）：黑 / 白名单 SSID，按实际默认出口判断，命中时临时
  切 `direct`、离开恢复默认模式；`WIFI_PROXY_ON_NON_WIFI` 决定非 Wi-Fi 出口；网络未知保持现状；热点不算
  上联网；不关核心、不轮询。
- 生命周期随 listener：`initialize` / `start` / `close` 照 sing-box `lifecycle_start.go` / `lifecycle_close.go`；
  重载时规格不变则保留、变了则关旧建新（concord 重载模型）；切网经 engine hooks 在
  `Engine::reset_network` 之后通知（sing-box `InterfaceUpdated`）。
- 状态与诊断（Q4 定案，照 NetProxy `internal/inbound/diagnostic.go`）：concordd 执行
  `concord tools ebpf status --json`（照 `cmd_tools_ebpf.go`，只读，不挂载、不改路由），按 `ParseProbeReport`
  校验后经自己的 API 给可读文本（raw 才给 JSON）；`service start` 前和面板诊断页都用它。预检通过不代表已
  接管，实际状态看核心日志的结构化事件（`tc_runtime` 等）。核心 `GET /ebpf`（内容照 sing-box
  `EBPFRuntimeDiagnostics`，未知不显示为 0）是可选扩展点。诊断不用来改系统状态。`cleanup-tc` / `reclaim` 照搬为显式维护工具，concordd 不自动调用。
- 能力拒绝照 sing-ebpf `ProbeKernel`（含 6.6.0–6.6.46 LPM 拒绝），不回退到 iptables；拒绝时 listener
  启动失败，核心记 `ServiceFault`，concordd 把原因写进 `run/last_error` 并在面板展示。
- 按领域拆模块（core-ebpf，逐文件对应上游；具体模块表由 B1a 定）：配置与策略编译、local cgroup、
  local socket_assign、shared packet_rewrite / socket_assign、生命周期与回收、防回环与进程跟踪、预匹配与规则集、
  UDP NAT、诊断与预检、fake6。concordd 侧：`gen`（listener 与 rule-providers）、`apps`（包名 → uid，
  iptables 部分删除）、`mmdb`（`kite-cn` 来源）、`ebpf`（只读展示）。
- 已删除（sing-box 没有）：`rules.rs`、`watch.rs`、`cngate.rs`、`cnx.rs`、旧 `wifidirect.rs` 实现（Wi-Fi 自动
  切换本身保留，按 NetProxy 语义重写，见上）、supervisor 的崩溃清理与退避重启、FAIL_MODE、BLOCK_IPV6、
  热点通配（`HOTSPOT_IFACES` 的 `+` 迁移时展开为固定列表）。

## 守护进程自身（`concordd web ...`）

- `concordd web start`（service.sh 开机、安装、KernelSU 页面）：没有令牌就生成（0600）；面板端口被别的程序占着时报错退出；否则直接起 `concordd serve`（面板、核心看守、自动更新，写 `run/concordd.pid`），新会话（setsid）、oom_score_adj -1000，同 NetProxy 起 netproxyd 的方式。输出与旧 `web.sh` 相同（`tests/service.sh` 的 golden 由旧脚本录制）。
- 没有看门进程：serve 崩溃（被杀、panic=abort）后不自动拉起，面板、核心看守和自动更新停到下次 `web start` / `service start`（用户接受，同 NetProxy netproxyd）。核心在自己的会话里不受影响，下次 serve 用 pidfd 接管跟踪（WATCHDOG 已退役，核心退出后不自动重启）。
- `concordd web stop` SIGTERM serve，最多等 2 秒，删除 pid 文件和控制套接字；r9 的看门进程 `concordd guard`（`run/concordd.guard.pid`）若在升级后还在运行，也一并 SIGTERM，免得它再起 serve。

## 事务与锁

- 改变模块状态的操作（启停、应用、回滚、Geo 更新、面板改动、看守和自动更新）共用 `run/api.lock`；持锁者导出 `CONCORD_LOCKED=<pid>`，子进程不重复拿锁。看守和自动更新只尝试，忙时稍后重试。
- concordd 运行的子进程都在独立进程组里、带按操作区分的时限（`util::Limit`），超时整组 SIGKILL 并释放锁。
- 文件写入用同目录临时文件 + rename（`util::write_atomic`），配置与凭据 0600。

## Shell 约定

- 迁完的脚本直接删除，不留转发薄壳；`native/concordd/tests/static_checks.rs` 核对已删脚本在设备文件里没有调用者。模块管理器入口只调 `bin/concordd`，不留判断、默认值推导或兜底文案。

- 面向 Android `/system/bin/sh`（mksh）、busybox ash、toybox sh；只写 POSIX 语法。入口脚本的测试（`tests/entries.sh`）和语法检查在 dash、mksh、busybox sh 下都要通过。
- Shell 不放新的业务逻辑；新能力加在 concordd 的对应模块，Shell 入口只转发。
- 记录状态变化的触发者：`CONCORD_CALLER` + `service.log` 的 caller 行保留（父进程命令行里的换行等控制字符写成空格，一条记录一行）。

## 构建与发布

- `.github/workflows/release.yml`：core 任务在 x86_64 上交叉编译核心（`cargo xtask build-core --prepare` 取上游固定提交并打补丁，再 `cargo xtask build-core`；C/C++ 部分用与上游 release.yaml 相同的 musl-cross 20261001 工具链，sha256 固定；缓存 cargo registry / git 和 `target/core-src/target`，键为 `tools/core.lock` + 补丁的哈希），带 `CORE_FEATURES=ebpf`，ebpf-progs 的 TC / cgroup 对象先单独编好经 `CORE_EBPF_TC_OBJ_DIR` 交给 core-ebpf-tc 嵌入，并用 `tools/bpf-objects-check.sh` 检查（构建机路径、r11、`cargo xtask stackcheck --functions`、md5 两两不同、`tools/bpf-golden.sha256`；BPF 程序是 aya-ebpf Rust、只出 bpfel，Q7 定案）；另加 sudo 集成测试 job 跑托管 runner 能跑的特权上游测试（Q11 定案，其余 `#[ignore]` + `KITE_EBPF_PRIV=1`），产物 `core-arm64` 由 build 任务放进 `files/bin/concord`；core-ebpf 任务（arm64）编 ebpf-progs 全部对象、跑 workspace 单元 / 特权测试与成员覆盖检查、对对象做同一套检查（另加 loader fixtures 比对）；concordd 任务构建静态 aarch64 musl（含 fmt / clippy correctness / 单元测试，另跑 xtask 的 fmt / clippy / 单元测试），面板任务 `cargo xtask build-panel --no-install`；build 任务（依赖 core、core-ebpf、concordd、面板）在 arm64 上 `cargo xtask fetch-bins`、对入口脚本做三种 sh 的语法检查、跑 `tests/entries.sh`（三种 sh），再用打包的 concordd 跑 cargo 集成测试（含面板端到端，headless Chromium）；推 `r9` / `r9-fixN` tag 才发布。打包时 `files/bin/kited`、`files/lib` 存在即失败。
- concordd 的依赖保持最少并锁版本（`Cargo.lock`）：`libc`、`saphyr-parser`（r9 的 `concord-core-ebpf` 路径依赖只为 `Ebpf::cleanup`，随崩溃清理删除，B3；现只按路径依赖纯 Rust 的 `core-ebpf-config`）；测试专用（dev-dependency，不进二进制）：`regex`、`miniz_oxide`。新增依赖要说明理由和 release 体积变化。

## 模块管理器入口（`module.rs`）

- `customize.sh`（安装器 source）：`[ "$ARCH" = arm64 ] || abort`；`set_perm` 给 `$MODPATH/files/bin/concordd` 加执行位（解压出来是 0644）；`concordd install "$MODPATH" "$BOOTMODE"` 的每行输出交给 `ui_print`；`$MODPATH/files` 还在（concordd 没跑到复制完）就 `abort`。r9 的 `CONCORD_EB_*` iptables 遗留是否由 customize.sh 在升级时一次删除**待用户确认**（建议如此，见 `docs/ebpf-config.md` §10），确认前不加。
- `concordd install`：与旧 customize.sh 逐步相同：建目录；面板升级过的核心（`bin/concord.user`）比随包的新就保留（版本号按数字段比较）；复制 bin / scripts / 面板（旧版本留下的 `lib/` 删除）；旧版本遗留的清理（iptables 数据面标记 `run/legacy_iptables.pending`、SIGKILL 旧 httpd / updater / watchdog、删已迁进 concordd 的脚本，列表是 `module.rs` 的 `MIGRATED`）；保留用户文件（新默认存为 `*.new`，未改过的模板 profile 直接换新）；生成令牌（0600）；`set_perm` 同安装器（属主、权限、SELinux `system_file`）；settings.ini 迁移、r7 `SUB_URL` 迁成配置；系统运行中（`BOOTMODE=true`）且 `WEB_AUTO_START` 为 1 时 `concordd web restart`。
- `service.sh`：`/data/adb/concord/bin/concordd boot &`。`concordd boot`：settings.ini 不存在就报错退出（旧脚本 source 失败也是到此为止）；模块被禁用（模块目录有 `disable`）就退出；等 `sys.boot_completed=1`（每 2 秒查一次）再等 10 秒；`WEB_AUTO_START`（默认 1）为 1 起 `concordd web start`，`AUTO_START` 为 1 起 `concordd service start`，两者都带 `CONCORD_CALLER="service.sh boot"`（service.log 的 caller 行不变）。
- `action.sh`：`CONCORD_CALLER=action.sh exec .../concordd service action`。
- `uninstall.sh`：`exec .../concordd uninstall`：`service stop`、`web stop`，删除数据目录；`CONCORD_DIR` 为空、相对路径或 `/` 时什么都不做、退出 1。
- settings.ini 只由 concordd 读（`settings::Ini`，同一个键出现多次时第一个生效，和 concordd 其他地方一致）；入口脚本都不再 source 它（旧 service.sh / customize.sh source 时最后一个生效）。
- 测试：`tests/entries.sh` 模拟安装器（`ui_print` / `abort` / `set_perm`）、`getprop` 和 `sleep`，golden 由旧入口脚本录制（`ORIG=<旧版本> UPDATE_GOLDEN=1`）：安装器输出、数据目录的文件 / 权限 / 内容、开机等待、启动的每条 `concordd web|service` 命令及其 caller、卸载清理；另测重复键、安装失败 abort、卸载拒绝危险目录、入口脚本的行数。

