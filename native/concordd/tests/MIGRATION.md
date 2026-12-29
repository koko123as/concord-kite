# 测试迁移映射（schema 6 / B3）

规则（AGENTS.md）：测试只迁移或增加，不删减；删掉的功能，其用例在新位置有同意图的用例，或在此写明去向。

## settings（b3-settings）

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `src/settings.rs` `schema_6_leaves_a_new_key_the_user_set`：新键已存在时删旧行 | 同名用例 | 按 docs/settings-schema-6.md §1 改为：新键全部已手写时不覆盖、旧行留作退役行并写 INFO；只存在其中一个新键时旧行删除、另一个新键取旧值 |
| `schema_6_keeps_what_it_does_not_rename` 中 `DNS_HIJACK` 原样保留 | `schema_6_dns_hijack_becomes_dns_mode` | DNS_HIJACK 已定案改名为 EBPF_LOCAL_DNS_MODE / EBPF_SHARED_DNS_MODE（1 → hijack，其他 → off） |
| `bypass_cn_setting_is_a_switch`、`schema_6_direct_cn_becomes_bypass_cn`、`schema_5_keeps_the_direct_cn_value` 中的 `EBPF_BYPASS_CN` | 同名用例 | 拆为 EBPF_LOCAL_BYPASS_CN / EBPF_SHARED_BYPASS_CN，两键都断言 |
| `sing_box_fields_have_keys_with_their_defaults` 的 sing-box 默认（cgroup / packet_rewrite / 空 network / 通配展开接口） | 同名用例 + `fresh_install_is_netproxy_android_json` | 新装默认改为 NetProxy android.json |

## 安装脚本

| 原行为 | 新位置 | 说明 |
|---|---|---|
| r9 `rules.rs::aux_down` 拆除 `CONCORD_EB_*` iptables / ip6tables 链、`CONCORD_EB_FC*`、`run/ebpf.v6fwd` 的 FORWARD REJECT | `customize.sh`（升级安装且 BOOTMODE=true 时一次删除，命令失败忽略，不加规则） | 用户 2026-12-30 确认（Q9）。尚无自动化用例：`tests/entries.sh` 的 customize.sh 用例待补（需 iptables 桩记录 -S / -D / -F / -X） |
