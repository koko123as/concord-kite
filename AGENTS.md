# Concord TProxy 编码代理指南

本文件规定在本仓库工作的约束。跨组件契约以 [ARCHITECTURE.md](ARCHITECTURE.md) 为准；用户当前明确的指令优先于这里的默认做法，但不绕过下面的硬约束。

## 硬约束

- **运行时只有两个常驻进程：concordd 和 concord 核心。** 不加回 kited 进程、`concordd ebpf run`、`concordd guard` 或别的看门 / 辅助常驻进程；concordd 崩溃后不自动拉起（用户已接受）。核心崩溃后 concordd 不做清理、不退避重启（已删除；遗留由下次核心启动的回收处理，同 sing-box）。
- **eBPF 入站与 reF1nd sing-box 完全一致。** 行为与实现逻辑照 reF1nd/sing-box `reF1nd-testing-next`（分析基准 `8fcc403`）与 reF1nd/sing-ebpf（`c897f17c110c`）逐文件移植到 Rust：字段、默认值、校验与报错、判决顺序、数据面、防回环、进程跟踪、预匹配、UDP NAT、generation、启停顺序与回滚、关闭失败重试、遗留回收与 instance slot、能力检查与拒绝、诊断与预检，全部一次做完，没有「首期不做」。提交说明写对应的上游文件与函数；移植模块同时移植上游单测的意图。唯一有意保留的差异是 `local.fake6`。两个原版核心本身就不同的（规则语言、出站模式、YAML 格式、重载模型、API 传输）保持 concord 原样；契约见 `docs/ebpf-config.md`；G0 的 Q1–Q12 已由用户定案为「完全按照 NetProxy 的逻辑」（NetProxy-Project/NetProxy，NetProxy 无对照的几项按原建议；定案表与依据见该文 §13）。文中标「待用户确认」的事项（目前只有 r9 iptables 遗留的清理方式）在用户答复前不实现、不擅自定。
- **eBPF 是核心的入站。** 配置是 concord `listeners:` 里的 `type: ebpf`（name 固定 `kite-ebpf`），没有顶层 `ebpf:` 段；订阅自带的 listener 丢弃。数据面代码全在 `native/core-ebpf`。
- **concordd 不执行 `ip` / `iptables` / `ip6tables` / `tc`。** concordd 只生成配置、启停核心、面板，以及 Wi-Fi 自动切换（按 NetProxy `docs/guide/wifi-policy.md`：只读 rtnetlink / nl80211 事件判定实际出口，经 Clash API 切核心的出站模式，DNS 参数变化时重新生成并重载；不关核心、不轮询）；不改路由、不碰 netfilter、cgroup、bpffs、fake6 网卡。eBPF 诊断由 concordd 执行 `concord tools ebpf status --json` 并经自己的 API 展示（照 NetProxy `internal/inbound/diagnostic.go`；预检不代表已挂载），核心的 `GET /ebpf` 诊断钩子是可选扩展点、只供展示；诊断结果不用来改任何系统状态。实际模式为 `direct` 时 concordd 在运行时把启用的 eBPF 路径 dns-mode 投影为 `off`，不改保存的偏好（NetProxy `runtime.go::WithDNSBypass`）。不加回任何 iptables 数据面或兜底（分应用 mangle、热点 TPROXY、DNS REDIRECT、gid 标记、IPv6 fail-fast）。FAIL_MODE 及其 iptables 拦截例外作废（FAIL_MODE 已删除）。
- **内核对象名照 sing-box 运行时分配。** 程序 / map 名、TC filter 身份与优先级、instance slot、路由偏好等与 sing-ebpf 字节级一致，不自起名字、不 pin。旧 kited 的 `kited_*` / `KITED_*`、tc handle `0x4b49`、`/sys/fs/bpf/kited`、表 2026 / pref 7990 的 fwmark 规则只用于一次性清理，不得再创建。
- **核心从源码构建，改动只以补丁集存在；核心不 fork。** 核心是上游 concord-net/concord 在 `tools/core.lock` 固定提交的源码，加上 `native/core-patches/*.patch`（每个开头一行说明），由 `cargo xtask build-core` 编成静态 aarch64 musl；不 fork、不改上游仓库，不下载预编译核心。补丁约定：只加 eBPF 入站需要的**通用扩展点**（listener 工厂、engine hooks、socket 注册钩子、诊断钩子、预检子命令、listener 级 dns-hijack；定义见 `docs/engine-hooks.rs`，与补丁 0001 一致），扩展点本身不含 eBPF 语义；补丁可以跨多个 crate（用户已同意）；不给 concord 加它原本没有、且与 eBPF 入站无关的语义（如新的规则目标、新的出站模式）。升级上游提交：改 `tools/core.lock`（和 `files/bin/concord.tag`），补丁打不上时按报错重做那个补丁（见 `native/core-patches/README.md`）。核心是 GPL-3.0-or-later：补丁和随核心编译的 crate（`native/core-ebpf`）都在本仓库源码里，发布物（模块 zip）的 README 写明对应源码（上游提交 + 补丁 + 本仓库 tag）；改核心相关的东西时保持这条说明准确。
- **只用 Rust 写原生代码。** 不引入 Go 或其他语言的代码、工具链和依赖；sing-box / sing-ebpf 的 Go 与 C 是移植对象，逐文件对照改写为 Rust（BPF 程序用 aya-ebpf Rust 逐文件重写、只出 bpfel，Go asm 程序用 Rust 原始指令移植：Q7 定案）。
- **全部用 Rust，Shell 只剩模块管理器的四个入口。** 仓库里的设备侧 Shell 只有 `customize.sh`、`service.sh`、`action.sh`、`uninstall.sh`（只调 `bin/concordd`；customize.sh 只保留安装器约定所必需的几行：架构检查、`set_perm`、`ui_print`、`abort`；r9 iptables 遗留是否由它在升级时一次删除**待用户确认**，确认前不加），入口的业务在 concordd `module.rs`（`concordd install` / `boot` / `uninstall`），入口不 source settings.ini；迁进 concordd 的脚本直接删除，不留过渡薄壳，所有调用方（其他脚本、concordd、面板、文档、测试）改为直接调 concordd 子命令（终端用法写 `/data/adb/concord/bin/concordd <命令组> ...`）。新的业务逻辑写进 concordd 的领域模块。仍在 Shell 里的旧逻辑按 ARCHITECTURE.md 的迁移表逐个搬走：先建立输入输出对照测试，再删旧实现。
- **设备路径只经 `paths::Layout` 推导。** 不在业务代码里拼 `/data/adb/concord/...`；测试通过 `CONCORD_DIR` 等环境变量注入目录。设备上的目录布局不做迁移，除非用户明确要求。
- **依赖最少、锁版本。** concordd 新增 crate 需说明理由，选仍在维护的库（YAML 不用 serde_yaml / serde_yml），在 PR 里写明 musl release 体积变化。常驻进程不内置 TLS，下载调用 `bin/curl`。
- **不可信内容要限量。** 订阅、下载、覆写脚本：限制大小和时间，能降权就降权运行。
- 仓库里不得出现本机路径、订阅地址、令牌、节点凭据或设备日志原文；测试用匿名 fixture。

## 新增命令组 / 接口时

- 同步：concordd CLI 用法（`main.rs` 的 USAGE 与 README）、面板（`panel/src`）、入口脚本和测试（`native/concordd/tests/api.rs` 契约、`daemon.rs`、`panel_e2e.rs`，入口变化还有 `tests/entries.sh`）。
- 面板 API 的 JSON 字段、状态码、错误文案变化时，在提交说明里列出受影响的调用方（Shell / concordd / 面板 / tests）。
- 给用户看的消息保持中文，生成器的 `WARN/INFO/ERROR` 措辞变化要更新 golden。

## 验证

- concordd 的行为测试是 cargo 集成测试（`native/concordd/tests/*.rs`，`cargo test` 一起跑）：`settings`、`lock`、`static_checks`、`gen`、`profile`、`geo`、`service`、`api`、`daemon`、`dataplane`、`panel_e2e`。golden 和 fixture 仍在 `tests/<名字>/`；`UPDATE_GOLDEN=1` 重录（看 diff 再提交），`CONCORDD=路径` 测另一个构建（CI 用打包的静态二进制），`REQUIRE_PANEL=1` / `REQUIRE_NODE=1` 让缺面板构建 / node / playwright 时失败而不是跳过。共用的计数（`ok` / `FAIL` 行，`-- --nocapture` 可见）、grep 式断言和放置桩的函数在 `tests/common/mod.rs`。
- 测试替身只用 Rust（`tests/common/`），不写新的 `#!/bin/sh` 桩、Python 或 Node 脚本：
  - 手机上的程序由多调用桩 `concord-stub` 扮演（`tests/common/stub.rs`，`Cargo.toml` 里的 `[[bin]]`，随测试编译、不进模块）：测试用 `common::stub(路径)` 把它按程序名软链进临时目录，按 argv[0] 选角色（ip、iptables、ip6tables、tc、pidof；生成器剔除节点用的一次性核心是烘焙角色 `sanitize-core`，放在 `bin/concord`），调用按行追加到 `$STUB_DIR/calls`（不设时为链接所在 `bin/` 的上一级目录，链接不在 `bin/` 里时为它自己的目录），预置的应答也从那里读；ip / iptables / ip6tables 还认 `STUB_NOISE=1`（两路输出各打一行）和 `STUB_FAIL=扩展正则`（命中的调用失败）。每个角色的输出与它替换的旧脚本逐字节相同，旧脚本录的 golden 不动。新的桩加成 concord-stub 的角色（源码不要放在 `tests/<目录>/main.rs`，否则会被 cargo 当成集成测试）。
  - 网络对端是测试进程里的线程：`tests/common/doubles.rs`（订阅服务器、模拟核心控制器含 websocket、核心探测入站）、`tests/common/http.rs`（最小 HTTP/1.x）；测试用 APK / PNG 由 `tests/common/apk.rs` 生成，配置生成的 golden 用 `tests/common/yaml.rs` 按语义比较。
  - 测试专用依赖（dev-dependency，不进发布二进制）：`regex`、`miniz_oxide`（`apk.rs` 的 deflate）。
  - 需要路径等设置的桩（按场景应答、靠标志文件切换行为、exec 回 concordd、要被按命令行找到的假核心）用 `common::stub_with(路径, 角色, &[(键, 值)])`：复制一份 concord-stub，把 `STUB_ROLE=角色` 和设置写在文件尾（stub 从 `/proc/self/exe` 读回）。设置随文件走：concordd 复制它（profile worker 的私有 `bin/curl`）或清空环境时仍有效，也不会传给 stub 运行的程序。常用设置：`STUB_DIR`（记录目录，即测试的临时目录）、`STUB_DATA`（数据目录）、`STUB_CONCORDD`（被测的 concordd）、`STUB_REAL_CURL`（主机的 curl）。角色清单见 `stub.rs` 的 `main`，每个角色注明服务哪个测试。
  - 只有两处保持 Shell：`tests/dataplane.rs` 的 `v6fake.sh`（测的是 concordd 认得旧版的 sh 看守进程）；`tests/api.rs` 对照用的冻结 CGI（`API_SERVER=cgi`）以 `sh` 调用的 `scripts/*.sh` 和它的 busybox 替身 `bbwrap`（参照物本身是 Shell）。
  - 必须是独立进程、按命令行被找到的假程序也是角色：假核心 `core-loader`（`bin/concord`，核心是静态 ELF，`concordd service` 和 supervisor 都直接执行）记下调用后以 `concord-fake-core` 的名字继续（TProxy 监听，`STUB_CORE=controller` 时再加控制器 PUT /configs，应答来自 `$STUB_DIR/ctl.queue`），`sleep` 角色当只需存在的核心。其余假服务（Geo / 图标下载源、核心控制器、探测入站）是测试进程里的线程：`http::serve_until_drop`（丢弃句柄即关端口）、`http::static_files`。
  - Python 只剩 Playwright（`tests/panel/e2e.py`）和 api / daemon 里按语义比较 JSON 的断言（`JSON_CMP`、`json_ok`）。
- Shell 测试只剩模块管理器入口：`tests/entries.sh`（dash、mksh、busybox sh 都要过），CI 另对四个入口和 `tests/*.sh` 做三种 shell 的 `-n` 语法检查。
- 开发 / CI 工具是 `cargo xtask`（`xtask/`，在仓库根目录运行）：`build-panel [--no-install]`、`fetch-bins`、`build-core [--prepare]`、`stackcheck 对象 [程序...]`，取代了 `tools/build-panel.sh`、`tools/fetch-bins.sh`、`native/kited/tools/stackcheck.py`（行为、下载地址、输出路径和提示相同）；`build-kited` 已随 kited 删除（eBPF 程序是 `native/core-ebpf/ebpf-progs`，CI 编好经 `CORE_EBPF_TC_OBJ_DIR` 交给 core-ebpf-tc）。不再加 Shell / Python 构建脚本；xtask 有自己的 fmt / clippy / 单元测试（CI 的 concordd 任务），`rustfmt.toml` 与 concordd 相同（它用 `#[path]` 引入 `sha256.rs`）。
- Rust：`cargo test`、`cargo fmt --check`、`cargo clippy -- -D clippy::correctness`（concordd、core-ebpf、xtask 各自）。编译用 `-j1`。整个核心不必本地编（CI 的 core 任务编）。
- 修缺陷先写能复现的测试；改解析器补 fixture / golden。
- 守护进程以子进程运行 `concordd service ...` 和 `concordd ebpf status|diag`（执行 `concord tools ebpf status --json`，解析后展示可读文本，raw 才给原始 JSON）；测试里用 `CONCORDD_SERVICE_CMD=<桩>`、`CONCORDD_EBPF_CMD=<桩>` 换掉它们（只给测试用）。`concordd service rules up|down`、`rules.rs`、`watch.rs`、旧 `wifidirect.rs`（Wi-Fi 自动切换按 NetProxy 语义重写，不移植旧实现）及 `tests/dataplane.rs` 里驱动 ip / iptables / tc 桩的用例随 brief「一、4」删除（B3）；concordd 新代码不得再调用这些桩所扮演的命令，静态检查（`static_checks.rs`）要核对 concordd 二进制不再执行 `ip` / `iptables` / `ip6tables` / `tc`。
- 测试只迁移或增加、不删减：删掉功能的用例在新位置要有同意图的用例，映射表写 `native/concordd/tests/MIGRATION.md`；移植的每个 sing-ebpf / sing-box 模块同时移植其单测意图（测试名在提交说明里对上上游测试名）。需要 root / netns / 真加载 BPF 的上游测试（Q11 定案）：release.yml 加 sudo 集成测试 job 跑托管 runner 能跑的，其余 `#[ignore]` 并以 `KITE_EBPF_PRIV=1` 在本机 / 真机跑；`testing/checksumoffload` 移植为 `cargo xtask` 子命令，不进模块（Q12）。
- 真机相关（KernelSU、eBPF、热点、多用户）无法在 CI 验证的，在汇报里写明需要的真机验证命令（SELinux 是否允许核心 unshare(CLONE_NEWNET) 与建 veth / netkit、netd 占用的 cgroup 钩子、kill -9 后重启的遗留回收、切网与热点开关后的 TCP / UDP、多用户 / 工作资料 uid、三种 DNS 模式、`direct` 时 DNS 接管确实关闭、Wi-Fi 黑白名单切换与恢复、首次升级的 r9 遗留清理）。
- CI 只手动派发 `release.yml`（workflow_dispatch）；同分支新派发会取消旧 run，等跑完再派；不同分支可并行；`API_SERVER=cgi` 对比步的 4 项失败不计。CI 红加新的 fix 提交，同一失败 3 轮不过就停下汇报。

## Git

- 提交身份 `fk-box bot <bot@fk-box>`，Conventional Commits（`feat`、`fix`、`refactor`、`docs`、`ci`、`chore`，scope 用组件名如 `concordd`、`core`、`core-ebpf`、`panel`、`scripts`）。
- `git add` 写明路径；不加 Co-authored-by；不 force push；不发 PR 评论。
- 移植提交的 body 写对应的上游文件与函数（如 `protocol/ebpf/config.go::normalizeBypassMarks`、sing-ebpf `internal/core/tc.go`）。
- 一次提交一个主题；多文件或有运行时影响的提交要写 body（行为变化、影响范围、验证结果）。
- PR 以 draft 打开；不合并、不打 tag、不发版，除非用户明确要求。
