# 预发布包准备（r28 空闲可领第 6 项；不打 tag、不发版）

两部分：① 打包产出 zip 的自动校验（`tools/zip-check.sh`，build job 的「Check the zip」步）；
② `docs/device-check.md` §8a 点按清单与 `docs/interface-sweep.md`「需真机」行的逐项核对。

## ① zip 校验：`tools/zip-check.sh <zip> [<module.prop> [<update.json>]]`

| 编号 | 检查 | 失败时说明什么 |
|---|---|---|
| Z1 | `<zip>.sha256` 与 zip 一致 | 上传 / 发布的校验和与包不符 |
| Z2 | 文件清单**恰好**是 28 项（面板 `assets/index-*.js`、`index-*.css` 按模式匹配）：META-INF 两个、README/CHANGELOG、4 个入口脚本、module.prop、webroot/index.html、files/settings.ini、files/profile.yaml、files/bin 的 concord/concordd/curl/qjs/gidrun/concord.tag、files/scripts 三个数据文件、files/run 的 Country.mmdb/GeoSite.dat 与面板 5 个文件 | 缺文件（装上跑不起来）或多文件（files/lib、kited、files/scripts/*.sh、源码、测试混进包） |
| Z3 | 权限：`*.sh` 与 `files/bin/*` 为 755（concord.tag 644），其余 644 | 模块管理器解压后不能执行 / 数据文件被当可执行 |
| Z4 | 包内 module.prop 有 id/name/version/versionCode/author/description/updateJson，`id=concord_tproxy`，versionCode 为数字，且与仓库 module.prop 逐字相同 | 升级被当成另一个模块，或打进了旧的 module.prop |
| Z7 | update.json 的 version、versionCode 与包内 module.prop 相同 | 管理器的「检查更新」看到的版本与包不一致 |
| Z5 | files/bin/concord、concordd 是 aarch64 ELF（e_machine 0xb7）且不含 `/lib/ld-` 加载器路径 | 架构错或变成动态链接（手机上没有 musl 加载器） |
| Z6 | 除二进制与 geo 数据外的文本文件里没有构建机路径（`/home/runner`、`/Users/`、`/github/workspace`、`/root/.cargo`、`/home/<用户>/`） | 泄露构建机路径 / 用户名（仓库规则「无本机路径」） |

- 本地核对（确认，2027-01-01）：integrate ff70426 的 PR run 53142077658 产出的
  `concord_tproxy-36-merge.zip` 全部通过（28 个文件，version v0.1.1+3-r9-fix3 / 903）；人为删 qjs、
  把 service.sh 改 644、加一个含 `/home/runner` 的文件、把 update.json 的 versionCode 改 904，分别由
  Z2、Z3、Z6、Z7 报 FAIL 并退出 1。
- **D-Z1 清单写死而不是「至少包含」。** 参考：build job Package 步已有的逐项 `test -x`/`test ! -e`
  （缺 concordd/concord/curl/qjs/gidrun、带 files/lib、带 kited、scripts 里有 .sh 都拒绝）。理由：
  Package 步只能查它想到的禁项，写死清单能把「多出来的任何东西」也挡住；加文件时改这一处清单即可。
- **D-Z2 放在 Package 之后、Release 之前，作为 build job 的一步。** 理由：tag 构建时坏包不会被
  `gh release create` 发出去；非 tag 构建时上传的 `concord_tproxy` 产物也已校验。不新建 job
  （需要的就是刚打出的那个文件，不必再传一次产物）。
- **D-Z3 只用 sh + unzip + od，不加依赖。** 理由：build job 已装 zip/unzip；ELF 头用 `od` 读，
  不依赖 `file` 的输出措辞。

## ② 点按清单核对（§8a S1-1..S1-17 ↔ interface-sweep「需真机」20 行）

| interface-sweep 行 | §8a 项 | 结论 |
|---|---|---|
| 仪表盘 / 状态卡 电源、重试 | S1-1 | 覆盖 |
| 代理 / 启动（核心未运行时） | —（同 API `a=core&op=start`，S1-1 走的是状态卡） | **缺**：建议加 S1-18「代理页 → 启动」（核心停止时进代理页点启动，期望与 S1-1 相同，组列表随后出现） |
| 配置 / 全部更新、添加（URL/文件）、同步 | S1-4 | 覆盖（「文件」分段没单列，推断 e2e 已覆盖契约，真机只差真实订阅网络，可不加） |
| 代理集合 / 更新（HTTP） | S1-5 | 覆盖 |
| 工具 / 资源 / 更新国内网段 | S1-10 | 覆盖 |
| 工具 / 网络 20 个开关 | S1-7 | 覆盖 |
| 工具 / 网络 cgroup 接管状态、虚拟 IPv6 状态、Wi-Fi 状态（只读） | — | **缺**：建议加 S1-19「网络页只读状态行」：切 `EBPF_LOCAL_PLANE=cgroup`、开虚拟 IPv6、连/断名单内 Wi-Fi 后各看一次状态行与 `a=status` 的 `wifiDirect` 一致 |
| 工具 / 访问控制 | S1-9 | 覆盖 |
| 工具 / 常规 开机自启、面板后台开机自启 | S1-13 | 覆盖（User-Agent 为静态 OK，不需真机） |
| 工具 / 更新 自动更新订阅、检查更新 / 重试、升级 | S1-12 | **部分**：S1-12 只写检查 / 升级；建议在 S1-12 或新 S1-20 补「自动更新订阅」开关（开后等一个周期看 profiles 的更新时间变化，`run/service.log` 有更新记录） |
| 工具 / 诊断 | S1-11 | 覆盖 |
| 工具 / eBPF 诊断 | S1-11 | 覆盖 |
| 工具 / 关于 / 重启核心 | S1-2 | 覆盖 |
| 策略组图标 | S1-14 | 覆盖 |
| 工具 / 更新 / 升级确认 | S1-12 | 覆盖 |
| webroot 两个按钮 | S1-15 | 覆盖 |
| action.sh | S1-16 | 覆盖 |

- §8a 另有 S1-3（出站模式）、S1-6（组延迟，F3）、S1-8（可清空列表，F1）、S1-17（应用失败，F2），
  对应 interface-sweep 中 OK / 已修的行，是有意加的真机旁证，保留。
- 结论（确认，按两份文档逐行对照）：20 行中 17 行有对应项，2 行缺（代理页启动、网络页只读状态行），
  1 行部分缺（自动更新订阅）。**本项没有直接改 device-check.md**：c2 正在同一位置（§8a 之后）加
  §8b（模拟器），此处改会冲突；建议 m 在合入 c2 的 §8b 之后把 S1-18..S1-20 并进 §8a 表尾。

## 发版前还要做的（本项不做，记给 m / 用户）

- module.prop 的 version / versionCode、update.json（version、versionCode、zipUrl、changelog 的 tag）、
  CHANGELOG.md 新版本节：r10 已改齐（v0.1.2 / 1000，见 `docs/release-prep.md`）。build job 的
  「Check release metadata and notes」每次构建都查 tag 与三者对应（`tools/release-notes.sh --check`），Z4/Z7 保证三者彼此一致。
- 真机按 device-check.md 全表跑一遍（含上面建议补的 S1-18..S1-20）。
