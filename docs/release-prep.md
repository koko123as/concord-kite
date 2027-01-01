# 发版清单：r10

> 用户 2027-01-02 00:21 CST 点头发正式版 r10（版本号与发布说明取法均为用户定）。合入 main、打 tag 由 m 执行。

## 1. 前置（都满足才打 tag）

- 原挡发版项（默认 TCP+UDP + `socket_assign` 下 eBPF 入站的 UDP NAT / reply sweeper）已修（`StartUdpReplySweeper` 接线，批 69 `509f9e7`）。
- RESERVED6 绕过缺陷的修复已合入（批 72 `3c50ffb`），模拟器 API34「接管 uid 2000」通过。
- 批 73、⑤b 根 crate 退役、⑦ close_unclaimed 合入后 `integrate/ebpf` release 工作流 `jobs=all` GREEN。
- main 上（PR #36 合入后）release 工作流 GREEN。
- 真机清单：`docs/device-check.md` §8a；预发布 zip 检查：`docs/prerelease-check.md`。

## 2. 版本号（已改，一个提交）

r10 起不再沿用 `v<核心版本>+<补丁数>-<发布名>`：模块版本是用户定的 `v0.1.2`，tag 是 `r10`，两者不再互相包含。
tag 与元数据的对应改由 `tools/release-notes.sh --check <tag>` 检查（见 §3）。

| 文件 | 字段 | 旧值（r9-fix3） | r10 |
|---|---|---|---|
| `module.prop` | `version` | `v0.1.1+3-r9-fix3` | `v0.1.2` |
| `module.prop` | `versionCode` | `903` | `1000`（大于 903，Magisk / KernelSU 按它判断更新） |
| `update.json` | `version` | `v0.1.1+3-r9-fix3` | `v0.1.2` |
| `update.json` | `versionCode` | `903` | `1000` |
| `update.json` | `zipUrl` | `.../releases/download/r9-fix3/concord_tproxy-r9-fix3.zip` | `.../releases/download/r10/concord_tproxy-r10.zip` |
| `update.json` | `changelog` | `.../concord-kite/r9-fix3/CHANGELOG.md` | `.../concord-kite/r10/CHANGELOG.md` |
| `CHANGELOG.md` | 首节标题 | `## 下一版（草稿……）` | `## r10（2027-01-02）`，草稿说明块删去 |

注意（推断：模块更新检查按 NetProxy `updates.go::latestRelease` 只读 update.json 元数据）：`module.prop` 的
`updateJson` 指向 `main` 分支的 `update.json`，合入 main 到 tag 作业发出 Release 之间，已装用户检查更新会拿到
尚不存在的 zipUrl（404），所以合入 main 后应尽快打 tag；也因此 tag 要打在 main 合入后的提交上。

## 3. 发布说明（已改）

build 作业「Check release metadata and notes」步骤：

1. `tests/release/release-notes-test.sh`：`tools/release-notes.sh` 的自检（RN1–RN8：取段、`r1` 不误配 `r10`、末段、缺段 / 空段失败、`--check` 对错）。
2. `tools/release-notes.sh --check <tag>`：update.json 的 zipUrl / changelog 指向 `<tag>`，version / versionCode 与 module.prop 相同，CHANGELOG 有非空的 `## <tag>` 段。tag 构建取 tag 名；其余构建取 update.json zipUrl 里的 tag，所以预跑就能发现缺段。
3. `tools/release-notes.sh <tag>` 抽出该段（不含标题，Release 标题即 tag）写到 `$RUNNER_TEMP/release-notes.md`，Release 步骤 `gh release create ... --notes-file "$RELEASE_NOTES"`，不再用整份 CHANGELOG.md。
