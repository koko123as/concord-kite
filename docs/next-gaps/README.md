# next-gaps：集成前的对照结论（2026-12-30）

只读对照、未编译的研究文档；每条结论标「确认」/「推断」并写上游 文件::函数。

| 文件 | 内容 | 一句话结论 |
|---|---|---|
| `01-outbound-port-reservation.md` | sing-box 出站端口预留 vs NetProxy | NetProxy 经其打包的核心在 local socket_assign 下一直启用 → 建议补 0001（`SocketHook::before_connect` / `redial_after`）+ 0003（`open_tcp` 与重拨循环），不删 |
| `02-b2-patch-gaps.md` | 0003 / 0002 三个缺口 + 核心单测 CI 登记 | `listen_tcp` 返回 `Registered`（EasyTier 节点监听有真实调用方）；删 `SocketRole::Dns`（上游无此概念、无消费者）；Strict 用 `RouteProgram::demands().process`；release.yml 片段已写好未合入 |
| `03-b1bcd-wiring-checklist.md` | B1b/B1c/B1d 用户态接线 | 按 runtime-core `StartStage` 逐段列 concord-kite 文件 / 函数与上游对照，附顺序 |
| `04-b1g-b1h-unported.md` | b1g 6 项 + b1h 两个压力事件 | 全部 NetProxy 可达 → 全部移植；给出位置与工作量，标出可立即在 workspace 内做的子集 |
| `../device-check.md` | 真机验证 7 项 | 可直接粘贴执行的 adb / su 脚本与记录表 |
