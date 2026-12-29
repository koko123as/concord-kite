//! S0 草案：kite eBPF 入站需要的 concord 通用扩展点（不参与编译）。
//!
//! 约定（AGENTS.md「补丁约定」）：核心不 fork；这些定义以 `native/core-patches/*.patch` 加进
//! concord 上游（`tools/core.lock` 固定的提交），补丁可以跨多个 crate，但只加通用扩展点，
//! eBPF 逻辑全部在 `native/core-ebpf`（构建时复制为 checkout 里的 `kite/core-ebpf`）。
//! 扩展点对 eBPF 一无所知：名字、类型、注释里都不出现 eBPF 语义，别的扩展也能用。
//!
//! 落点（concord 上游路径，参照 g0/inventory.md 第 4 节）：
//!
//! | 扩展点 | 定义放在 | 接线 |
//! |---|---|---|
//! | ① listener 工厂 | `crates/common/src/ext.rs`（新） | `crates/config/src/listener/parse.rs::parse_listener`（未知 `type` 先查已注册工厂，再报 `unsupport proxy type`）、`listener/mod.rs::ListenerKind::Extension`、`crates/engine/src/inbounds.rs::service`、`crates/inbound/src/listener.rs::Service::Extension`、`listeners.rs::reconcile_with` |
//! | ② engine hooks | 同上 | `crates/engine/src/engine.rs`（`reset_network` 之后、模式切换、`reload_profile_forcing` / `config_update_as` 成功后）、`crates/engine/src/resources/rule_providers.rs`（provider 更新）、`crates/controller/src/routes.rs`（`PATCH /rules/disable`） |
//! | ③ socket 注册钩子 | 同上 | `crates/net/src/sockets.rs`（`new_tcp_socket`、`bind_udp*`、`listen_tcp`）、`crates/net/src/held.rs`、`crates/dns/src/dialer.rs`、`crates/inbound/src/bind.rs`、`crates/platform/src/tproxy_udp.rs::bind_foreign`、`crates/engine/src/dns_server.rs`、`crates/platform/src/listen.rs`、`crates/controller/src/lib.rs`、`crates/platform/src/icmp.rs`、`crates/tun/src/redirect/listener.rs` |
//! | ④ 诊断钩子 | 同上 | `crates/controller/src/routes.rs`：`(GET, [route])` 交给已注册的诊断钩子（现补丁 0001 的 `GET /ebpf` 改为经此钩子；传输形式待定 Q4） |
//! | ⑤ 预检子命令 | 同上 | `bins/desktop/src/main.rs::main`：`run` 分支之前加 `tools <name> …` 分支（否则落入嵌入模式等 token） |
//! | ⑥ listener 级 dns-hijack | `crates/tun/src/dns.rs` 的 `DnsMatcher` 移到 / 再导出到 `crates/common/src/dns_relay.rs` | `ListenerDeps::dns` 给 `tunnel.live_dns()`（与 `crates/engine/src/tun.rs` 给 tun 的同一个 `Arc<dyn DnsHijack>`） |
//!
//! 安装：`bins/desktop/src/main.rs` 在解析参数之后、`standalone::run` / `check::run` 之前调用
//! `concord_common::ext::install(Extensions { .. })`（feature `ebpf` 时由 `kite_ebpf.rs` 构造）。
//! 没装扩展的核心行为与上游完全相同。
//!
//! sing-box 对照：`adapter.Inbound` + `inbound.Register`（①）、`adapter.NetworkManager` /
//! `adapter.Router` / `adapter.RuleSet` / `adapter.InterfaceUpdateListener`（②）、
//! `route/network_ebpf.go` + `common/dialer/ebpf_self_bypass_linux.go`（③）、
//! `adapter.EBPFDiagnosticsProvider`（④）、`cmd/sing-box/cmd_tools_ebpf.go`（⑤）。

use std::any::Any;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// 扩展返回的错误：只需可显示、可跨线程。
pub type ExtError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// 取消订阅：drop 即注销（对应 sing-box 回调的 unregister 闭包）。
pub struct Subscription(Option<Box<dyn FnOnce() + Send + Sync>>);
impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f()
        }
    }
}

// =====================================================================================
// ① listener 工厂
// =====================================================================================

/// listener 的原始 YAML 映射（已去掉 `name` / `type`），值用 concord-config 现有的值树类型
/// （`crates/config/src/raw.rs` 的 `Value`；此处写作关联类型以免草案绑死名字）。
pub trait RawListener: Send + Sync {
    fn keys(&self) -> Vec<String>;
    /// 按 YAML 原样转成 JSON 值树（核心-ebpf 用 serde 反序列化，未知字段拒绝）。
    fn to_json(&self) -> serde_json::Value;
}

/// 解析期能拿到的、来自同一份配置的信息（不访问运行时）。
pub struct ParseEnv<'a> {
    /// `dns.fake-ip-range` / `dns.fake-ip-range6`（未配置为 None）。sing-box 从 FakeIP store 读。
    pub fake_ip_v4: Option<(std::net::Ipv4Addr, u8)>,
    pub fake_ip_v6: Option<(std::net::Ipv6Addr, u8)>,
    /// `rule-providers` 的名字集合：`bypass-rule-set` 引用不存在的名字在解析期报错（sing-box NewInbound 第 15 步）。
    pub rule_provider_names: &'a [String],
    /// 运行平台（sing-box 的 `runtime.GOOS`，`include-package` 等只在 android 合法）。
    pub os: &'static str,
    /// 本配置中同类型扩展 listener 的个数（core-ebpf 用来实现「至多一个、名字固定」）。
    pub same_type_count: usize,
}

/// 解析后的规格：可比较（重载时决定保留还是关旧建新）、可调试打印。
pub trait ListenerSpec: Send + Sync + fmt::Debug + Any {
    fn same_as(&self, other: &dyn ListenerSpec) -> bool;
    fn as_any(&self) -> &dyn Any;
    /// ⑥：listener 自带的 dns-hijack 列表（`tun.dns-hijack` 同语法）。空 = 不劫持。
    fn dns_hijack(&self) -> &[String] {
        &[]
    }
}

/// 注册到核心的工厂。`type_name` 不能与 `LISTENER_TYPES` 里的内置类型重名。
pub trait ListenerFactory: Send + Sync + 'static {
    fn type_name(&self) -> &'static str;

    /// 配置期：纯解析与校验（sing-box `NewInbound` 中不触碰运行时的部分，顺序照搬）。
    /// 返回 Err 时整份配置失败，错误文本原样给用户（与 `parse_listener` 的硬错误同级）。
    fn parse(&self, name: &str, raw: &dyn RawListener, env: &ParseEnv<'_>)
        -> Result<Arc<dyn ListenerSpec>, ExtError>;

    /// 构造实例（还不启动）。sing-box `NewInbound` 剩余部分：拿 engine hooks、socket 注册表等。
    /// 没有 engine hooks → `missing network manager`；需要 self-bypass 而注册表未准备 →
    /// `eBPF self-bypass sockets were not prepared`（文本由扩展自己给）。
    fn build(&self, name: &str, spec: Arc<dyn ListenerSpec>, deps: ListenerDeps)
        -> Result<Arc<dyn ExtensionListener>, ExtError>;
}

/// 核心给扩展 listener 的依赖。
#[derive(Clone)]
pub struct ListenerDeps {
    /// 连接入口：把接管到的 TCP / UDP 交给 concord 的规则与出站（`ListenCtx::tcp_meta` + `hand_off`）。
    pub sink: Arc<dyn InboundSink>,
    /// ⑥：核心 DNS 应答者（`tunnel.live_dns()`，与 tun 相同）。spec.dns_hijack() 为空时也给，扩展不用即可。
    pub dns: Arc<dyn concord_common_dns_relay::DnsHijack>,
    /// ②
    pub engine: Arc<dyn EngineHooks>,
    /// ③：进程级 socket 注册表（由扩展在 install 时提供、核心各处回调）。扩展从这里拿回自己的实现。
    pub sockets: Option<Arc<dyn SocketHook>>,
}

/// 生命周期：照 sing-box 的 `Start(StageInitialize)` / `Start(StageStart)` / `Close`。
/// 核心在 `Listeners::reconcile_with` 里调用：新建 → initialize → start；规格变了或被删 → close；
/// 规格相同（`same_as`）→ 不动。close 返回 Err 时核心记日志并丢弃句柄——失败保留与重试是扩展
/// 自己的事（sing-box `internal/ebpfcleanup` 也在入站自己那边）。
pub trait ExtensionListener: Send + Sync + 'static {
    fn initialize(&self) -> Result<(), ExtError>;
    /// 失败时扩展已自行回滚（`combineStartError(err, cleanupStartFailure())`）；核心记 `ServiceFault`。
    fn start(&self) -> Result<(), ExtError>;
    fn close(&self) -> Result<(), ExtError>;
}

/// 交给 concord 的一条流的元数据（映射到 concord `FlowMeta`，补丁负责转换）。
pub struct InboundMeta {
    pub inbound_name: String,      // "kite-ebpf"
    pub inbound_type: &'static str, // "ebpf"（IN-TYPE）
    pub source: SocketAddr,
    pub destination: SocketAddr,
    /// 进程信息（sing-box `lookupProcessInfo`：cookie → tracker → 缓存的 pid 查找）。None = 让 concord 按
    /// `find-process-mode` 自己找。
    pub process: Option<ProcessOwner>,
    /// shared 下客户端的 MAC（concord 无 SRC-MAC 规则，只进连接元数据 / 日志）。
    pub source_mac: Option<[u8; 6]>,
    /// ⑥ 命中 dns-hijack：核心直接 DNS 应答，不进规则。
    pub dns_hijack: bool,
}

pub struct ProcessOwner {
    pub pid: u32,
    pub uid: u32,
    pub path: Option<String>,
    pub package: Option<String>,
}

/// UDP「连接」：扩展自己维护 NAT 会话与回包（sing-box `udp_nat.go`），核心只读写报文。
pub trait PacketConn: Send + Sync {
    fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn send(&self, buf: &[u8], from: SocketAddr) -> io::Result<usize>;
    fn set_timeout(&self, idle: Duration);
    fn close(&self);
}

pub trait InboundSink: Send + Sync {
    fn tcp(&self, meta: InboundMeta, stream: tokio::net::TcpStream);
    fn udp(&self, meta: InboundMeta, conn: Box<dyn PacketConn>);
}

// =====================================================================================
// ② engine hooks（核心 → 扩展的查询与通知）
// =====================================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Rule,
    Global,
    Direct,
}

/// 一条 concord 规则的结构化视图（只读快照）。预匹配用；映射哪些条件可静态判定是扩展的事（待定 Q2）。
#[derive(Clone, Debug)]
pub struct RuleView {
    pub index: usize,
    pub enabled: bool,
    /// 规则类型原文（`IP-CIDR`、`DST-PORT`、`RULE-SET`、`AND` …）。
    pub kind: String,
    pub payload: String,
    /// 目标（`DIRECT`、`REJECT-DROP`、组名…）。
    pub target: String,
    /// `no-resolve`、`src` 等附加参数原文。
    pub params: Vec<String>,
    /// 逻辑规则的子规则。
    pub children: Vec<RuleView>,
}

#[derive(Clone, Debug)]
pub enum EngineEvent {
    /// 配置重载成功（`PUT` / `PATCH /configs`、SIGHUP）。规格未变的扩展 listener 收到它后重读快照。
    Reloaded,
    /// `PATCH /configs` 改了 mode（待定 Q3）。
    ModeChanged(Mode),
    /// `PATCH /rules/disable` 改了规则启停（sing-box `RouteRuleStatusSource`）。
    RuleStatusChanged,
    /// 名为 `name` 的 rule-provider 内容更新完成。
    RuleProviderUpdated { name: String },
}

/// rule-provider 的只读视图（sing-box `adapter.RuleSet` 中入站用到的部分）。
pub trait RuleProviderView: Send + Sync {
    fn name(&self) -> &str;
    /// `ipcidr` / `classical` / `domain`。
    fn behavior(&self) -> &str;
    /// 只取目的 IP CIDR（sing-box `ExtractIPSet`，映射见 docs/ebpf-config.md §7）。
    fn destination_cidrs(&self) -> Vec<(IpAddr, u8)>;
    /// 集合里每条都是纯目的 CIDR 时返回 Some（sing-box `StaticDestinationPrefixes`），否则 None。
    fn static_destination_prefixes(&self) -> Option<Vec<(IpAddr, u8)>>;
}

pub trait EngineHooks: Send + Sync + 'static {
    fn mode(&self) -> Mode;
    fn rules(&self) -> Vec<RuleView>;
    fn rule_provider(&self, name: &str) -> Option<Arc<dyn RuleProviderView>>;
    /// 订阅 `EngineEvent`。回调在核心的任务里排队、出锁后按序投递（sing-ebpf runtime 的可重入约定），
    /// 扩展不得在回调里同步调用会回到引擎锁的方法。sing-box：先订阅再读快照，防止漏更新。
    fn subscribe(&self, on_event: Box<dyn Fn(EngineEvent) + Send + Sync>) -> Subscription;
    /// 默认网络切换：`Engine::reset_network` 关完连接、清完 DNS 缓存**之后**调用
    /// （sing-box `InterfaceUpdateListener.InterfaceUpdated`，唯一的清流边界）。
    fn subscribe_network_change(&self, on_change: Box<dyn Fn() + Send + Sync>) -> Subscription;
    /// 扩展检测到 Android 默认网络变化时请核心重置网络（现补丁 0002 的 netchange → reset_network）。
    fn reset_network(&self);
    /// 路由是否需要进程信息（`find-process-mode` 与规则里的 PROCESS-* / UID）；sing-box `NeedFindProcess`。
    fn need_find_process(&self) -> bool;
    /// 核心出站 `routing-mark`。
    fn routing_mark(&self) -> u32;
}

// =====================================================================================
// ③ socket 注册钩子（自身防回环）
// =====================================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketRole {
    OutboundTcp,
    OutboundUdp,
    DnsUpstream,
    Listener,
    TproxyReply,
    Controller,
    Icmp,
    Other,
}

/// 注册结果：注销时交回（sing-box 地址钩子模式下的 cookie 影子，拨号失败要用它删除影子）。
pub struct SocketToken(pub u64);

/// concord 自建的每个 socket 在**创建后、首个 connect / sendmsg / bind 之前**调用 `created`；
/// 关闭时、或拨号失败放弃该 socket 时调用 `released`。注册失败的出站 socket 不得使用
/// （同 `Protection::Refused`），注销按注册的逆序（LIFO）。没装钩子时核心零开销跳过。
pub trait SocketHook: Send + Sync + 'static {
    fn created(&self, fd: std::os::fd::RawFd, role: SocketRole) -> io::Result<SocketToken>;
    fn released(&self, token: SocketToken);
}

// =====================================================================================
// ④ 诊断钩子
// =====================================================================================

pub trait DiagnosticsHook: Send + Sync + 'static {
    /// 路径段名（`"ebpf"` → `GET /ebpf`）。
    fn route(&self) -> &'static str;
    /// `deep` = sing-box `EBPFDiagnosticsRequest.deep`（附内核运行时：程序与 map 占用）。
    /// None = 当前没有该扩展的 listener（控制器回 404，与现补丁 0001 一致）。传输形式待定（Q4）。
    fn snapshot(&self, deep: bool) -> Option<serde_json::Value>;
}

// =====================================================================================
// ⑤ 预检子命令
// =====================================================================================

pub trait ToolCommand: Send + Sync + 'static {
    /// `concord tools <name> …` 的 name（`"ebpf"`）。
    fn name(&self) -> &'static str;
    /// argv 从 name 之后开始。只读预检不得挂载或改路由（`status`）；维护命令（`cleanup-tc --apply`、
    /// `reclaim`）照 sing-box 由用户显式调用。返回进程退出码。
    fn run(&self, args: Vec<OsString>) -> i32;
}

// =====================================================================================
// 安装
// =====================================================================================

#[derive(Default)]
pub struct Extensions {
    pub listeners: Vec<Arc<dyn ListenerFactory>>,
    /// ③ 进程级：在引擎建出第一个 socket 之前就位（sing-box 在 NetworkManager 构造时准备 SelfBypass）。
    pub socket_hook: Option<Arc<dyn SocketHook>>,
    pub diagnostics: Vec<Arc<dyn DiagnosticsHook>>,
    pub tools: Vec<Arc<dyn ToolCommand>>,
    /// 进程退出前的清理（sing-box `box_ebpf_cleanup.go`）：`standalone::run` 返回前调用。
    pub on_exit: Vec<Box<dyn Fn() + Send + Sync>>,
}

/// 只能调一次（OnceLock）；第二次返回 Err。
pub fn install(_ext: Extensions) -> Result<(), Extensions> {
    unimplemented!("草案")
}

// 草案里引用的 concord 模块名占位。
mod concord_common_dns_relay {
    /// = `concord_common::dns_relay::DnsHijack`（crates/common/src/dns_relay.rs:19）。
    pub trait DnsHijack: Send + Sync + 'static {}
}
