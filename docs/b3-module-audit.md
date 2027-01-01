# concordd 模块对照 NetProxy（初步，只读，未删除任何代码）— 2026-12-30 01:50 CST

依据：仅 grep NetProxy-Project/NetProxy main 的 docs 与 ARCHITECTURE.md 关键词 + 对 kite 模块职责的已知理解；均为「推断」，删除前需逐文件确认。

| 模块 | 职责 | NetProxy 有无对应 | 建议 |
|---|---|---|---|
| cngate.rs | EBPF_DIRECT_CN 严格档规则门控 | 无（brief 已删严格档） | 删 |
| cnx.rs | 国内判定相关辅助（推断） | 无 | 删（先读确认） |
| mmdb.rs | Country.mmdb 解析/CN 判定 | NetProxy 用 geoip/cn 规则集，不在宿主解析 mmdb | 不确定：kite-cn 规则集生成可能仍需要读 mmdb → 列清单，不删 |
| geo.rs | GeoIP/GeoSite 自动更新 | NetProxy 有资源/Catalog 更新（docs 提及 geoip） | 保留（按 NetProxy 改，推断） |
| exitip.rs | 面板出口 IP 查询 | docs 无出口 IP 关键词 | 删（面板引用记给 B4） |
| ebpfprobe.rs | 旧内核能力预检 | NetProxy 用 `sing-box tools ebpf status` | 删，改由 `concord tools ebpf status --json`（B1h/诊断） |
| ebpf.rs | 旧 kited ebpf: 段生成/管理 | 由 listener 投影取代 | 删/重写进 gen（B3 后续块） |
| rules.rs | iptables 辅助规则 | 无（禁止 iptables） | 删（r9 遗留已由 customize.sh 清理） |
| fake6.rs | 假 IPv6 | NetProxy 无，但为唯一例外 | 保留 |
| wifidirect.rs | 旧 Wi-Fi 自动直连（轮询、cmd/dumpsys） | NetProxy 有 wifi-policy，但实现不同 | 删旧实现，按 NetProxy 重写（rtnetlink/nl80211 事件） |
| watch.rs | 轮询与应用热刷新 | 无 | 删 |
| supervisor.rs | 核心监管 + 崩溃退避重启 | NetProxy 有生命周期控制器，无退避重启（brief 已删） | 保留启停，删退避重启/崩溃清理部分 |
| apps.rs | 包名→uid 解析 | 有（分应用） | 保留，删 iptables 部分 |
| apk.rs | 安装管理器 APK？（推断） | NetProxy 完整版安装 NetProxy.apk | 不确定 → 清单 |
| update.rs / updater.rs | 模块/核心更新检查 | NetProxy 有热更新/maintenance | 不确定 → 清单 |
| profile.rs / fetch.rs | 订阅配置管理 | NetProxy 有 Catalog/订阅 | 保留 |
| gen.rs / yaml.rs | 生成核心配置 | 有 | 保留，改投影 listener |
| api.rs / web.rs / http.rs / json.rs | 面板 API | 有管理 API | 保留 |
| service.rs / corebin.rs / module.rs / paths.rs / timer.rs / util.rs / sha256.rs / settings.rs | 基础设施 | 有 | 保留 |

settings 键（随删除同步退役，未做）：HEALTH_TUNE / HEALTH_MIN_INTERVAL / KEEPALIVE_TUNE / SKIP_BAD_NODES（NetProxy 无对应，推断，不确定）、UPDATE_VIA_CORE、SUB_TLS_VERIFY（不确定）。
