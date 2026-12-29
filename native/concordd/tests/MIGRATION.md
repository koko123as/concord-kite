# 测试迁移映射（schema 6 / B3）

规则（AGENTS.md）：测试只迁移或增加，不删减；删掉的功能，其用例在新位置有同意图的用例，或在此写明去向。

## settings（b3-settings）

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `src/settings.rs` `schema_6_leaves_a_new_key_the_user_set`：新键已存在时删旧行 | 同名用例 | 按 docs/settings-schema-6.md §1 改为：新键全部已手写时不覆盖、旧行留作退役行并写 INFO；只存在其中一个新键时旧行删除、另一个新键取旧值 |
| `schema_6_keeps_what_it_does_not_rename` 中 `DNS_HIJACK` 原样保留 | `schema_6_dns_hijack_becomes_dns_mode` | DNS_HIJACK 已定案改名为 EBPF_LOCAL_DNS_MODE / EBPF_SHARED_DNS_MODE（1 → hijack，其他 → off） |
| `bypass_cn_setting_is_a_switch`、`schema_6_direct_cn_becomes_bypass_cn`、`schema_5_keeps_the_direct_cn_value` 中的 `EBPF_BYPASS_CN` | 同名用例 | 拆为 EBPF_LOCAL_BYPASS_CN / EBPF_SHARED_BYPASS_CN，两键都断言 |
| `sing_box_fields_have_keys_with_their_defaults` 的 sing-box 默认（cgroup / packet_rewrite / 空 network / 通配展开接口） | 同名用例 + `fresh_install_is_netproxy_android_json` | 新装默认改为 NetProxy android.json |
| `tests/settings.rs` settings.def lint 正则 | 同处 | 新增类型 ints / ifnames / networks / marks / cidrs / ports / portranges / macs |
| `tests/settings.rs` 旧装缺 `DNS_HIJACK` 补 1（r5） | 同处 | 改断言 `EBPF_LOCAL_DNS_MODE` / `EBPF_SHARED_DNS_MODE="hijack"`，且无 `DNS_HIJACK=` 行 |
| `tests/settings.rs` `EBPF_DIRECT_CN` 默认 / 4→5 三档保留 / 3→4 补键 | 同处 | 改断言 `EBPF_LOCAL_BYPASS_CN` / `EBPF_SHARED_BYPASS_CN`（新装默认 1；旧值 1、2 → 1，其他 → 0），旧行消失；"2 = loose" 注释用例随旧键退役 |
| `tests/settings.rs` `WIFI_DIRECT_SSIDS` 默认空 / 用户值保留 | 同处 | 改断言 `WIFI_BLACKLIST`（原样搬入）、非空时 `WIFI_POLICY_ENABLED=1`，新装 `WIFI_POLICY_ENABLED=0` |
| `tests/settings.rs` `EBPF_LOCAL_PLANE` 默认 tc / 用户 cgroup 保留 | 同处 | 改断言 `EBPF_LOCAL_DATA_PLANE`（tc → socket_assign，cgroup 保留），单行、旧行消失 |
| `tests/settings.rs` 旧装 `HOTSPOT_IFACES="ap+ wlan9"` 原样保留 | 同处 | 改断言 `EBPF_SHARED_INTERFACE` 含用户精确名 wlan9、无通配，且无 `HOTSPOT_IFACES=` 行（settings-schema-6 §3） |
| `tests/settings.rs` 补键带注释 `experimental (needs IPV6_TPROXY=1)` | 同处 | IPV6_FAKE 注释改指 `EBPF_LOCAL_IPV6=1` |
| `tests/settings.rs` 3→4 日志 `EBPF_DIRECT_CN added` | 同处 | 同一次迁移里 step_6 改名，日志改断言 `EBPF_LOCAL_BYPASS_CN=0 (EBPF_DIRECT_CN unset…` |
| `tests/settings/*.out` / `*.log` 12 组样例（schema 5 结果） | 同名文件重录（schema 6 结果） | 用例数不变；仍断言文件逐字节、日志与退出码一致，第二次迁移无输出不改文件 |
| `tests/common/mod.rs::bre` 把 `\?` 当字面量 | 同处 | 按 GNU grep BRE 扩展把 `\?`、`\+` 译为可选 / 重复（schema 6 用例的 `="\?1"\?$` 依赖它）；现有用例无字面 `\?` / `\+` |

## 安装脚本

| 原行为 | 新位置 | 说明 |
|---|---|---|
| r9 `rules.rs::aux_down` 拆除 `CONCORD_EB_*` iptables / ip6tables 链、`CONCORD_EB_FC*`、`run/ebpf.v6fwd` 的 FORWARD REJECT | `customize.sh`（升级安装且 BOOTMODE=true 时一次删除，命令失败忽略，不加规则） | 用户 2026-12-30 确认（Q9）。尚无自动化用例：`tests/entries.sh` 的 customize.sh 用例待补（需 iptables 桩记录 -S / -D / -F / -X） |
