# Concord TProxy 编码代理指南

本文件规定在本仓库工作的约束。跨组件契约以 [ARCHITECTURE.md](ARCHITECTURE.md) 为准；用户当前明确的指令优先于这里的默认做法，但不绕过下面的硬约束。

## 硬约束

- **不加回任何 iptables 数据面选项。** 数据面只有 eBPF（`bin/kited`）；concordd `rules.rs`（原 `scripts/ebpf-rules.sh`）里的 eBPF 配套 ip / ip6tables 规则保留，不改其行为。
- **不改 concord 核心。** 核心按 `tools/bins.lock` 固定版本下载并校验 sha256。
- **只用 Rust 写原生代码。** 不引入 Go 或其他语言的代码、工具链和依赖；参考其他项目只参考结构。
- **全部用 Rust，Shell 只剩模块管理器的四个入口。** 仓库里的设备侧 Shell 只有 `customize.sh`、`service.sh`、`action.sh`、`uninstall.sh`（只调 `bin/concordd`；customize.sh 只保留安装器约定所必需的几行：架构检查、`set_perm`、`ui_print`、`abort`），入口的业务在 concordd `module.rs`（`concordd install` / `boot` / `uninstall`），入口不 source settings.ini；迁进 concordd 的脚本直接删除，不留过渡薄壳，所有调用方（其他脚本、concordd、面板、文档、测试）改为直接调 concordd 子命令（终端用法写 `/data/adb/concord/bin/concordd <命令组> ...`）。新的业务逻辑写进 concordd 的领域模块。仍在 Shell 里的旧逻辑按 ARCHITECTURE.md 的迁移表逐个搬走：先建立输入输出对照测试，再删旧实现。
- **设备路径只经 `paths::Layout` 推导。** 不在业务代码里拼 `/data/adb/concord/...`；测试通过 `CONCORD_DIR` 等环境变量注入目录。设备上的目录布局不做迁移，除非用户明确要求。
- **依赖最少、锁版本。** concordd 新增 crate 需说明理由，选仍在维护的库（YAML 不用 serde_yaml / serde_yml），在 PR 里写明 musl release 体积变化。常驻进程不内置 TLS，下载调用 `bin/curl`。
- **不可信内容要限量。** 订阅、下载、覆写脚本：限制大小和时间，能降权就降权运行。
- 仓库里不得出现本机路径、订阅地址、令牌、节点凭据或设备日志原文；测试用匿名 fixture。

## 新增命令组 / 接口时

- 同步：concordd CLI 用法（`main.rs` 的 USAGE 与 README）、面板（`panel/src`）、入口脚本和测试（`native/concordd/tests/api.rs` 契约、`daemon.rs`、`panel_e2e.rs`，入口变化还有 `tests/entries.sh`）。
- 面板 API 的 JSON 字段、状态码、错误文案变化时，在提交说明里列出受影响的调用方（Shell / concordd / 面板 / tests）。
- 给用户看的消息保持中文，生成器的 `WARN/INFO/ERROR` 措辞变化要更新 golden。

## 验证

- concordd 的行为测试是 cargo 集成测试（`native/concordd/tests/*.rs`，`cargo test` 一起跑）：`settings`、`lock`、`static_checks`、`gen`、`profile`、`geo`、`service`、`api`、`daemon`、`dataplane`、`panel_e2e`。golden 和 fixture 仍在 `tests/<名字>/`；`UPDATE_GOLDEN=1` 重录（看 diff 再提交），`CONCORDD=路径` 测另一个构建（CI 用打包的静态二进制），`REQUIRE_PANEL=1` / `REQUIRE_NODE=1` 让缺面板构建 / node / playwright 时失败而不是跳过。共用的桩、计数（`ok` / `FAIL` 行，`-- --nocapture` 可见）和 grep 式断言在 `tests/common/mod.rs`；手机上的程序（curl、ip、iptables、kited、pm、核心加载器等）仍是测试运行时写进临时目录的小脚本桩。
- Shell 测试只剩模块管理器入口：`tests/entries.sh`（dash、mksh、busybox sh 都要过），CI 另对四个入口、`tests/*.sh`、`tools/*.sh` 做三种 shell 的 `-n` 语法检查。
- Rust：`cargo test`、`cargo fmt --check`、`cargo clippy -- -D clippy::correctness`。编译用 `-j1`。
- 修缺陷先写能复现的测试；改解析器补 fixture / golden。
- 守护进程以子进程运行 `concordd service ...` 和 `concordd ebpf ...`；测试里用 `CONCORDD_SERVICE_CMD=<桩>`、`CONCORDD_EBPF_CMD=<桩>` 换掉它们（只给测试用），真实行为由 `tests/service.rs`（假核心 + 旧脚本录制的 golden）和 `tests/dataplane.rs`（ip / iptables / tc / kited 桩 + 旧脚本录制的 golden）覆盖。
- 真机相关（KernelSU、eBPF、热点、多用户）无法在 CI 验证的，在汇报里写明需要的真机验证命令。

## Git

- 提交身份 `fk-box bot <bot@fk-box>`，Conventional Commits（`feat`、`fix`、`refactor`、`docs`、`ci`、`chore`，scope 用组件名如 `concordd`、`kited`、`panel`、`scripts`）。
- `git add` 写明路径；不加 Co-authored-by；不 force push。
- 一次提交一个主题；多文件或有运行时影响的提交要写 body（行为变化、影响范围、验证结果）。
- PR 以 draft 打开；不合并、不打 tag、不发版，除非用户明确要求。
