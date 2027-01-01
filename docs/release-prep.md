# 发版准备清单（下一版）

> 只是清单：本分支不改 `module.prop` / `update.json` 的版本号，等用户点头后按下面一次改齐。打 tag、发版同样要用户点头。

## 1. 前置（都满足才发）

- 原挡发版项（默认 TCP+UDP + `socket_assign` 下 eBPF 入站的 UDP NAT / reply sweeper）已修（`StartUdpReplySweeper` 接线，批 69 `509f9e7`），待模拟器 / 真机确认。
- RESERVED6 绕过缺陷（kite-bypass 含 `::ffff:0:0/96` 让 IPv4 全部绕过核心）的修复已合入，且模拟器「接管 uid 2000」通过。
- `integrate/ebpf` 最新批次的 release 工作流 `jobs=all` GREEN（含 musl-smoke、build）。
- 模拟器工作流 API30 / API34 GREEN，`docs/device-check.md` §8b 结果表已填。
- 真机按 `docs/device-check.md` §8a 点按通过（root 设备，覆盖安装旧版 r9-fix3 一次、全新安装一次）。
- 预发布 zip 检查按 `docs/prerelease-check.md`。

## 2. 版本号（用户定名后一次改齐，一个提交）

沿用现有格式 `v<核心版本>+<补丁数>-<发布名>`，发布名即 tag 名（`r*` 才触发发布作业）。以 `<TAG>`、`<VER>`、`<CODE>` 代替：

| 文件 | 字段 | 现值（r9-fix3） | 改为 |
|---|---|---|---|
| `module.prop` | `version` | `v0.1.1+3-r9-fix3` | `<VER>` |
| `module.prop` | `versionCode` | `903` | `<CODE>`（必须大于 903，Magisk / KernelSU 按它判断更新） |
| `update.json` | `version` | `v0.1.1+3-r9-fix3` | `<VER>` |
| `update.json` | `versionCode` | `903` | `<CODE>` |
| `update.json` | `zipUrl` | `.../releases/download/r9-fix3/concord_tproxy-r9-fix3.zip` | `.../releases/download/<TAG>/concord_tproxy-<TAG>.zip` |
| `update.json` | `changelog` | `.../concord-kite/r9-fix3/CHANGELOG.md` | `.../concord-kite/<TAG>/CHANGELOG.md` |
| `CHANGELOG.md` | 首节标题 | `## 下一版（草稿……）` | `## <TAG>（<日期>）`，删掉草稿说明块 |

核对（推断：模块更新检查按 NetProxy `updates.go::latestRelease` 只读 update.json 元数据）：`version` 1–64 字符、`versionCode` ≥ 1；`module.prop` 的 `updateJson` 指向 `main` 分支的 `update.json`，所以 `update.json` 要在 zip 发布之后才随 main 生效，否则已装用户会拿到 404 的 zipUrl。

## 3. 发布说明

release 作业用整份 `CHANGELOG.md` 作 `--notes-file`（`.github/workflows/release.yml` 发布步骤）。文件很长时发布页会带上全部历史；要只放本版，需另改工作流（不在本清单范围，需用户决定）。
