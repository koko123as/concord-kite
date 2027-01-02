//! The panel's eBPF diagnosis text (`?a=ebpf_diag`, `concordd ebpf status|diag`, `service diag`):
//! the core's preflight report (`concord tools ebpf status --json`, parsed by core-ebpf-config) read
//! again by concordd, in Chinese, with a definite conclusion: 可用 / 可用但有注意事项 / 无法确认 /
//! 不可用. 无法确认 names the required checks that could not be decided and, as NetProxy
//! host/ebpf.go:53-55, is not a pass (422 ebpf.unsupported).
//!
//! What this layer adds to core-ebpf-config's FormatProbeOutput (NetProxy diagnostic.go), and why
//! (docs/open-questions.md「eBPF 诊断结论」):
//! - Findings the preflight cannot decide by itself are settled here where concordd can measure
//!   them: "TC namespace isolation" (socket assignment's CONFIG_NET_NS / CONFIG_VETH / CAP_SYS_ADMIN /
//!   CAP_NET_ADMIN) is read from /proc/config.gz, /proc/self/ns/net and /proc/self/status.
//! - A selected-object load that failed only because this core's `tools ebpf status` carries no
//!   eBPF objects ("… not built into this binary") is not a kernel answer: it is reported as
//!   「需启动验证」, not as a required check left unconfirmed (program types and helpers are still
//!   each loaded as minimal programs by the preflight).
//! - Warnings that are not checks ("No --local-interface was supplied", "Pass --interface …") are
//!   「说明」: NetProxy never passes --local-interface either (diagnostic.go ProbeOptions.Args).
//! - Every finding is shown with a Chinese title and explanation; the core's English text is kept
//!   only as 「核心原文」 where no translation exists. Every 未确认 item says why and how to check.
//! - With IPV6_FAKE=1 the fake IPv6 state is reported (projected or why not, address, preference,
//!   CONFIG_DUMMY), with the RFC 6724 note when the address is a ULA.
//!
//! The core's report itself is untouched (raw=1 still answers it byte for byte).
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use core_ebpf_config::diagnostic::{probe_scope, ProbeFinding, ProbeReport};

use crate::settings::Ini;

/// CAP_NET_ADMIN / CAP_SYS_ADMIN bit numbers (linux/capability.h)
const CAP_NET_ADMIN: u32 = 12;
const CAP_SYS_ADMIN: u32 = 21;

/// What concordd measures on this system for the checks the preflight leaves to startup.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostFacts {
    /// /proc/config.gz as `CONFIG_X` → value (`y`, `m`, …); None when it could not be read
    pub kconfig: Option<BTreeMap<String, String>>,
    /// why `kconfig` is None
    pub kconfig_why: String,
    /// /proc/self/ns/net exists (the kernel lists the net namespace only with CONFIG_NET_NS)
    pub netns: Option<bool>,
    /// CapEff of this process (/proc/self/status); the core is started by concordd as the same root
    pub cap_eff: Option<u64>,
}

/// One kernel option as far as this system shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kc {
    /// built in or a module (the value: y / m)
    On(String),
    /// the config is readable and the option is not set
    Off,
    /// no readable config
    Unknown,
}

impl HostFacts {
    /// Read them from /proc (nothing is changed; /proc/config.gz goes through zcat).
    pub fn read() -> Self {
        let (kconfig, kconfig_why) = read_kconfig();
        let netns = Some(Path::new("/proc/self/ns/net").exists());
        let cap_eff = std::fs::read_to_string("/proc/self/status").ok().and_then(|s| parse_cap_eff(&s));
        HostFacts { kconfig, kconfig_why, netns, cap_eff }
    }

    pub fn kc(&self, key: &str) -> Kc {
        match &self.kconfig {
            None => Kc::Unknown,
            Some(m) => match m.get(key).map(String::as_str) {
                Some(v @ ("y" | "m")) => Kc::On(v.to_string()),
                _ => Kc::Off,
            },
        }
    }

    fn cap(&self, bit: u32) -> Option<bool> {
        self.cap_eff.map(|c| c & (1u64 << bit) != 0)
    }
}

fn read_kconfig() -> (Option<BTreeMap<String, String>>, String) {
    const F: &str = "/proc/config.gz";
    if !Path::new(F).exists() {
        return (None, "内核没有提供 /proc/config.gz（未开启 CONFIG_IKCONFIG_PROC）".into());
    }
    let tries: [(&str, &[&str]); 3] = [("toybox", &["zcat", F]), ("zcat", &[F]), ("gzip", &["-dc", F])];
    for (prog, args) in tries {
        let mut c = std::process::Command::new(prog);
        c.args(args);
        let o = crate::util::run_limited(c, None, Duration::from_secs(5));
        if o.code == 0 && o.stdout.contains("CONFIG_") {
            return (Some(parse_kconfig(&o.stdout)), String::new());
        }
    }
    (None, "无法解压 /proc/config.gz（系统里找不到可用的 zcat）".into())
}

/// `CONFIG_X=v` lines (a `# CONFIG_X is not set` line is simply absent).
pub fn parse_kconfig(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.trim().split_once('='))
        .filter(|(k, _)| k.starts_with("CONFIG_"))
        .map(|(k, v)| (k.to_string(), v.trim_matches('"').to_string()))
        .collect()
}

/// `CapEff:\t000001ffffffffff`
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    status.lines().find_map(|l| l.strip_prefix("CapEff:")).and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
}

/// The state of IPV6_FAKE as gen projects it (settings.rs fake6_* are the one source).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fake6View {
    /// gen writes local.fake6
    pub projected: bool,
    /// why not, when not projected
    pub reason: Option<String>,
    /// the fake address (FAKE6 when valid, else by FAKE6_PREFER)
    pub addr: String,
    /// FAKE6_PREFER=ipv6
    pub prefer_ipv6: bool,
    /// the address is the user's own FAKE6
    pub custom: bool,
}

/// None when IPV6_FAKE is off.
pub fn fake6_view(ini: &Ini) -> Option<Fake6View> {
    use crate::settings::{fake6_configured, fake6_not_projected_reason, fake6_projected, gen_value};
    if gen_value(ini, "IPV6_FAKE") != "1" {
        return None;
    }
    let addr = fake6_configured(ini);
    let raw = ini.get("FAKE6");
    Some(Fake6View {
        projected: fake6_projected(ini),
        reason: fake6_not_projected_reason(ini).map(str::to_string),
        custom: !raw.is_empty() && raw == addr,
        addr,
        prefer_ipv6: gen_value(ini, "FAKE6_PREFER") == "ipv6",
    })
}

/// fc00::/7 (RFC 4193): label 13 and precedence 3 in RFC 6724's policy table (bionic getaddrinfo
/// _get_label / _get_precedence use the same values)
pub fn is_ula(addr: &str) -> bool {
    addr.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a.segments()[0] & 0xfe00 == 0xfc00)
}

/// How one finding reads after concordd's own look at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum St {
    Fail,
    Unknown,
    Warn,
    /// only the real startup can verify it (not an unconfirmed required check)
    Startup,
    /// not a check (a note about what was not asked)
    Info,
    Pass,
}

impl St {
    fn label(self) -> &'static str {
        match self {
            St::Fail => "失败",
            St::Unknown => "未确认",
            St::Warn => "警告",
            St::Startup => "需启动验证",
            St::Info => "说明",
            St::Pass => "通过",
        }
    }
    fn from_core(s: &str) -> St {
        match s {
            "PASS" => St::Pass,
            "WARN" => St::Warn,
            "FAIL" => St::Fail,
            _ => St::Unknown,
        }
    }
}

/// One finding as the panel shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub st: St,
    pub required: bool,
    pub scope: String,
    pub title: String,
    pub lines: Vec<String>,
    /// concordd changed the core's status (or the finding is concordd's own)
    pub adjusted: bool,
}

/// The conclusion's answers. `Inconclusive`: no required check failed, but a required check could
/// not be decided (or the command failed for a reason the report does not explain); like
/// NetProxy host/ebpf.go:53-55 it is not a pass (422 ebpf.unsupported), and the text names what
/// could not be decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Usable,
    UsableWithNotes,
    Inconclusive,
    Unusable,
}

/// The whole reading: items, conclusion, and whether the API answers ok.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub items: Vec<Item>,
    pub verdict: Verdict,
    /// the API's ok (else 422 ebpf.unsupported): no required check failed, none is left
    /// undecided (NetProxy host/ebpf.go:53-55), and the command's own error, if any, is only the
    /// required issues concordd has settled; true exactly for `Usable` / `UsableWithNotes`
    pub passed: bool,
    pub text: String,
}

fn map_zh(name: &str) -> &str {
    match name {
        "Array" => "数组映射（Array）",
        "Hash" => "哈希映射（Hash）",
        "LRUHash" => "LRU 哈希映射（LRUHash）",
        "LPMTrie" => "最长前缀匹配映射（LPMTrie）",
        "PerCPUArray" => "每 CPU 数组映射（PerCPUArray）",
        "SockMap" => "套接字映射（SockMap）",
        other => other,
    }
}

fn prog_zh(name: &str) -> &str {
    match name {
        "SchedCLS" => "TC 分类器程序",
        "CGroupSock" => "cgroup 套接字程序",
        "CGroupSockAddr" => "cgroup 套接字地址程序",
        "SkLookup" => "套接字查找程序（sk_lookup）",
        other => other,
    }
}

/// The finding's Chinese title.
pub fn title_zh(feature: &str) -> String {
    if let Some(m) = feature.strip_prefix("BPF map type ") {
        return format!("BPF 映射类型：{}", map_zh(m));
    }
    if let Some(p) = feature.strip_prefix("BPF program type ") {
        return format!("BPF 程序类型：{}（{p}）", prog_zh(p));
    }
    if let Some((h, p)) = feature.split_once(" for ") {
        if h.starts_with("bpf_") {
            return format!("BPF 辅助函数 {h}（{}）", prog_zh(p));
        }
    }
    if let Some(n) = feature.strip_prefix("local TC clsact qdisc ") {
        return format!("本机网卡 {n} 的 clsact 排队规则");
    }
    if let Some(n) = feature.strip_prefix("local TC interface ") {
        return format!("本机出口网卡 {n}");
    }
    if let Some(n) = feature.strip_prefix("TC interface framing ") {
        return format!("共享网卡 {n} 的链路封装");
    }
    if let Some(n) = feature.strip_prefix("interface ") {
        return format!("共享网卡 {n}");
    }
    let t = match feature {
        "TC namespace isolation" => "TC 私有网络命名空间与 veth",
        "local TC interface" => "本机出口网卡",
        "downstream interface" => "共享（热点）网卡",
        "LPM trie policy updates" => "LPM 策略表写入",
        "route netlink access" => "路由 netlink 读取",
        "locked-memory limit" => "锁定内存上限（RLIMIT_MEMLOCK）",
        "BPF JIT" => "BPF JIT 编译",
        "cgroup v2 hierarchy" => "cgroup v2 挂载",
        "process cgroup v2 path" => "当前进程的 cgroup v2 路径",
        "cgroup path" => "cgroup 路径",
        "cgroup local program facilities" => "本机 cgroup 接管设施",
        "TC local program facilities" => "本机 TC 接管设施",
        "TC shared program facilities" => "共享网络 TC 接管设施",
        "TC shared packet-rewrite facilities" => "共享网络数据包重写设施",
        "icmp_echo_reply reply facilities" => "假 IP ICMP 应答设施",
        "selected TC eBPF object" => "所选 TC eBPF 程序对象加载",
        "selected cgroup eBPF object" => "所选 cgroup eBPF 程序对象加载",
        "selected process-tracking eBPF objects" => "所选进程跟踪 eBPF 程序对象加载",
        "selected packet-rewrite eBPF object" => "所选数据包重写 eBPF 程序对象加载",
        "selected ForceIntercept ICMP eBPF object" => "所选 ICMP 应答 eBPF 程序对象加载",
        "IPv4 transparent TCP sockets" => "IPv4 透明 TCP 套接字（IP_TRANSPARENT）",
        "IPv4 transparent UDP sockets" => "IPv4 透明 UDP 套接字（IP_TRANSPARENT）",
        "SO_REUSEADDR socket option" => "IPv4 地址复用（SO_REUSEADDR）",
        "IPv4 packet information" => "IPv4 包信息（IP_PKTINFO）",
        "IPv4 original destination" => "IPv4 原始目的地址（IP_RECVORIGDSTADDR）",
        "IPv6 transparent TCP sockets" => "IPv6 透明 TCP 套接字（IPV6_TRANSPARENT）",
        "IPv6 transparent UDP sockets" => "IPv6 透明 UDP 套接字（IPV6_TRANSPARENT）",
        "IPv6-only listeners" => "IPv6 独立监听（IPV6_V6ONLY）",
        "IPv6 SO_REUSEADDR socket option" => "IPv6 地址复用（SO_REUSEADDR）",
        "IPv6 packet information" => "IPv6 包信息（IPV6_RECVPKTINFO）",
        "IPv6 original destination" => "IPv6 原始目的地址（IPV6_RECVORIGDSTADDR）",
        other => other,
    };
    t.to_string()
}

/// The core's fixed sentences in Chinese (kernel_probe.rs details); None: keep the original.
fn sentence_zh(s: &str) -> Option<&'static str> {
    Some(match s {
        "A clsact qdisc is already visible; inspection was read-only and startup still owns collision handling." => "网卡上已有 clsact 排队规则；本次只读检查，冲突处理在启动时进行。",
        "Addresses selected local packets to the internal delivery peer." => "把选中的本机数据包改写为发往内部投递端。",
        "Adds delivery Ethernet framing for raw-IP interfaces." => "为纯 IP 网卡（如移动数据）补上以太网帧头以便投递。",
        "Allows transparent IPv6 UDP reply sockets to bind their original source address." => "让 IPv6 透明 UDP 回包套接字能绑定原始源地址。",
        "Allows transparent UDP reply sockets to bind their original source address." => "让透明 UDP 回包套接字能绑定原始源地址。",
        "Applies UID and Android package policy." => "按 UID / 安卓应用执行分流策略。",
        "Applies configured local UID or Android package policy." => "按设置的 UID / 安卓应用执行本机分流策略。",
        "Applies local TCP connect and UDP sendmsg interception in the selected cgroup." => "在所选 cgroup 中接管本机 TCP 连接与 UDP 发送。",
        "Assigns packets to transparent TCP and UDP sockets without rewriting tuples." => "不改写地址端口，直接把数据包交给透明 TCP/UDP 套接字。",
        "Assigns the redirected datagram to the transparent UDP listener." => "把重定向的 UDP 数据报交给透明 UDP 监听。",
        "Bypasses the daemon directly by TGID without per-socket cookie state when the selected object loads." => "按进程号直接放行核心自身流量（可选优化）。",
        "Checks the local socket-cookie self-bypass map." => "查询本机套接字 cookie 放行表（防止核心流量回环）。",
        "Configured downstream interfaces use ingress and egress classifiers with token tuple rewriting; TC attachment is verified during startup." => "共享网卡使用入/出方向分类器改写地址；TC 挂载在启动时验证。",
        "Configured downstream interfaces use the ingress classifier and transparent socket assignment; TC attachment is verified during startup." => "共享网卡使用入方向分类器与透明套接字分配；TC 挂载在启动时验证。",
        "Consumes and expires cgroup redirect state." => "读取并过期 cgroup 重定向状态。",
        "Correlates cgroup socket ownership with the TC flow." => "把 cgroup 记录的套接字归属与 TC 流关联。",
        "Correlates redirect and recovery state by socket." => "按套接字关联重定向与恢复状态。",
        "Enables the preferred TCP listener fallback; TC loading falls back to direct socket lookup when unavailable." => "TCP 监听的优选路径；不可用时自动改用直接套接字查找。",
        "Finds the transparent UDP listener." => "查找透明 UDP 监听。",
        "Finds transparent TCP listeners and established sockets." => "查找透明 TCP 监听与已建立的连接。",
        "Identifies sockets for the optional cgroup self-bypass tracker." => "为可选的 cgroup 自身放行跟踪识别套接字。",
        "Identifies the process-owner entry to remove at socket release." => "套接字释放时找到要删除的进程归属记录。",
        "Keeps the IPv6 listener separate from the IPv4 listener." => "让 IPv6 监听与 IPv4 监听互不干扰。",
        "Marks isolated delivery and return packets as PACKET_HOST." => "把私有投递与回程数据包标记为发往本机。",
        "No --local-interface was supplied; default-interface selection and internal delivery-veth setup remain startup-only checks." => "没有指定本机出口网卡：出口网卡按默认路由在启动时选择，内部投递 veth 也在启动时创建，这两项只能启动时验证，不是预检缺项。",
        "No clsact qdisc is currently visible; startup may create it." => "网卡上暂时没有 clsact 排队规则，启动时会自动创建。",
        "No configured UID, application, or CIDR policy requires an LPM trie update." => "当前没有需要写入 LPM 表的 UID / 应用 / 网段策略。",
        "Pass --interface with one configured shared.interface value to validate its TC framing." => "没有配置共享（热点）网卡名，无法预检其链路封装；开启热点后由启动过程校验。",
        "Provides per-CPU TC counters and packet-rewrite scratch." => "提供每 CPU 的 TC 计数与改写暂存区。",
        "Provides per-CPU packet scratch storage and reply counters." => "提供每 CPU 的数据包暂存区与应答计数。",
        "Publishes bounded socket ownership state." => "写入有界的套接字归属状态。",
        "Publishes cgroup redirect and recovery state." => "写入 cgroup 重定向与恢复状态。",
        "Publishes original-flow assignment metadata." => "写入原始流的分配信息。",
        "Pulls packet headers a driver left in page fragments into the linear area." => "把驱动留在分页片段里的包头拉到线性区。",
        "RLIMIT_MEMLOCK is unlimited after automatic adjustment." => "自动调整后锁定内存不受限。",
        "Reads UDP checksums without assuming linear packet data." => "读取 UDP 校验和（不假定数据线性）。",
        "Reads cgroup controls, policy, and redirect state." => "读取 cgroup 控制、策略与重定向状态。",
        "Reads controls, policy, listeners, and assignment state." => "读取控制项、策略、监听与分配状态。",
        "Reads the UDP listener SOCKMAP." => "读取 UDP 监听的 SOCKMAP。",
        "Reads the links used by TC and policy-routing setup. Write permissions are checked by the real startup operations." => "读取 TC 与策略路由要用的网卡列表；写权限在启动时实际操作验证。",
        "Receives the local address of intercepted IPv6 UDP packets." => "取得被接管 IPv6 UDP 包的本地地址。",
        "Receives the local address of intercepted UDP packets." => "取得被接管 UDP 包的本地地址。",
        "Receives the original destination of intercepted IPv6 UDP packets." => "取得被接管 IPv6 UDP 包的原始目的地址。",
        "Receives the original destination of intercepted UDP packets." => "取得被接管 UDP 包的原始目的地址。",
        "Recomputes checksums after packet tuple rewriting." => "改写地址端口后重算校验和。",
        "Records the process that operates the socket." => "记录操作套接字的进程。",
        "Records the socket process user." => "记录套接字所属用户。",
        "Redirects selected local packets into the internal delivery veth." => "把选中的本机数据包转进内部投递 veth。",
        "Registers and releases consumer socket cookies for self-bypass." => "登记/释放核心套接字 cookie，用于放行核心自身流量。",
        "Registers socket cookies in the optional cgroup self-bypass tracker." => "在可选的 cgroup 自身放行跟踪中登记套接字。",
        "Releases socket cookies in the optional cgroup self-bypass tracker." => "在可选的 cgroup 自身放行跟踪中释放套接字。",
        "Releases socket references returned by lookup helpers." => "释放查找函数返回的套接字引用。",
        "Releases the selected listener reference." => "释放选中监听的引用。",
        "Removes failed assignments." => "删除失败的分配记录。",
        "Removes released sockets from the process-owner map." => "从进程归属表删除已释放的套接字。",
        "Removes socket process ownership at release; the bounded LRU owner map remains the fallback." => "套接字释放时删除进程归属；不可用时由有界 LRU 表兜底。",
        "Runs the selected TC classifier data path." => "运行所选的 TC 分类器数据路径。",
        "Selects the registered UDP listener during private-namespace socket lookup; TC delivery remains the fallback." => "在私有命名空间查找时直接选中 UDP 监听；不可用时由 TC 投递兜底。",
        "Socket assignment needs CONFIG_NET_NS, CONFIG_VETH, CAP_SYS_ADMIN for unshare/setns, and CAP_NET_ADMIN for veth/routes/transparent sockets. Creation and reentry are verified at startup; no netkit, redirect_peer or TCX requirement is added." => "套接字分配需要内核 CONFIG_NET_NS、CONFIG_VETH，以及 CAP_SYS_ADMIN（unshare/setns）与 CAP_NET_ADMIN（veth/路由/透明套接字）；不需要 netkit、redirect_peer 或 TCX。",
        "Stores UID, source CIDR, and destination bypass policies." => "保存 UID、源网段与目的放行策略。",
        "Stores bounded flow, redirect, and socket metadata." => "保存有界的流、重定向与套接字信息。",
        "Stores runtime controls." => "保存运行时控制项。",
        "Stores source MAC, host-address, and port policies." => "保存源 MAC、主机地址与端口策略。",
        "The JIT control is not readable; some kernels enable the JIT without exposing this sysctl." => "读不到 JIT 开关（/proc/sys/net/core/bpf_jit_enable）；有些内核默认开启 JIT 但不提供这个开关。",
        "The JIT is disabled; interpreting packet-path programs can substantially reduce throughput." => "JIT 已关闭，数据包程序改为解释执行，吞吐会明显下降。",
        "The interface exists and is administratively up." => "网卡存在且已启用。",
        "The interface exists but is not administratively up." => "网卡存在但未启用。",
        "The running kernel accepted a real LPM trie map update." => "内核接受了一次真实的 LPM 表写入。",
        "Timestamps TC assignment and independently retained return-route state." => "为 TC 分配与回程路由状态打时间戳。",
        "Timestamps packet-rewrite flow activity." => "为数据包改写的流活动打时间戳。",
        "Tracks UDP state expiry." => "跟踪 UDP 状态过期。",
        "Tracks socket ownership at connect and UDP sendmsg for process-aware routing without a procfs descriptor scan." => "在连接与 UDP 发送时记录套接字归属，用于按进程分流（可选）。",
        "Transfers original tuples across the private veth and back to their original interface." => "经私有 veth 转交原始连接并送回原网卡。",
        "Transparent IPv6 TCP listeners and socket assignment." => "IPv6 透明 TCP 监听与套接字分配。",
        "Transparent IPv6 UDP listeners and reply sockets." => "IPv6 透明 UDP 监听与回包套接字。",
        "Transparent TCP listeners and socket assignment." => "透明 TCP 监听与套接字分配。",
        "Transparent UDP listeners and reply sockets." => "透明 UDP 监听与回包套接字。",
        "Updates Ethernet framing only; socket-assignment IP addresses and ports remain unchanged." => "只更新以太网帧头；套接字分配不改 IP 与端口。",
        "Updates IPv4 checksums after packet tuple rewriting." => "改写后更新 IPv4 校验和。",
        "Updates transport checksums after packet tuple rewriting." => "改写后更新传输层校验和。",
        "Uses coarse monotonic time for the UDP flow-cache expiry fast path when available; the precise helper remains the fallback." => "可用时用粗粒度时钟加速 UDP 流缓存过期（可选）。",
        "Writes rewritten addresses and ports into packet data." => "把改写后的地址端口写回数据包。",
        "Writes the swapped addresses and Echo Reply type into packet data." => "把交换后的地址与 Echo Reply 类型写回数据包。",
        "Patches the IPv4 header checksum after swapping source and destination for a reply." => "交换源/目的地址后修正 IPv4 头校验和。",
        "Patches the ICMP/ICMPv6 checksum after the address swap and the Echo Reply type change." => "交换地址并改为 Echo Reply 后修正 ICMP/ICMPv6 校验和。",
        "Computes the checksum delta for the IPv6 pseudo-header address swap." => "计算 IPv6 伪首部地址交换的校验和差值。",
        "Bounces the synthesized reply back to the requester without a socket lookup or sk_assign." => "把生成的应答直接弹回请求方。",
        "Answers ForceIntercept-destined ICMP Echo Requests in place on the same TC classifiers local/shared interception already attaches." => "在已挂载的 TC 分类器上就地应答发往假 IP 的 ping。",
        "Loads the generated TC programs and their real map specifications without attaching a classifier." => "加载生成的 TC 程序及其真实映射定义（不挂载）。",
        "Loads the generated cgroup programs without attaching cgroup hooks." => "加载生成的 cgroup 程序（不挂载）。",
        "Loads the process-tracking hooks without attaching them." => "加载进程跟踪程序（不挂载）。",
        "Loads the generated shared packet-rewrite programs and their real map specifications without attaching a classifier." => "加载生成的共享网络改写程序及其映射定义（不挂载）。",
        "Loads the generated ForceIntercept ICMP programs without attaching a classifier." => "加载生成的 ICMP 应答程序（不挂载）。",
        _ => return None,
    })
}

/// A core detail in Chinese: the fixed sentences, the dynamic ones concordd knows, else 核心原文.
pub fn detail_zh(detail: &str) -> Vec<String> {
    let d = detail.trim();
    if d.is_empty() {
        return Vec::new();
    }
    for (sep, zh) in
        [(" Probe was inconclusive: ", "检测未得出结论，系统返回："), (" Load failed: ", "加载失败，系统返回：")]
    {
        if let Some((base, err)) = d.split_once(sep) {
            let mut v = detail_zh(base);
            v.push(format!("{zh}{err}"));
            return v;
        }
    }
    if let Some(z) = sentence_zh(d) {
        return vec![z.to_string()];
    }
    if let Some(rest) = d.strip_prefix("Automatic adjustment left RLIMIT_MEMLOCK at ") {
        let nums = rest.split(" bytes.").next().unwrap_or(rest);
        return vec![format!(
            "自动调整后锁定内存上限仍为 {nums} 字节；按此计费的内核上，后续 BPF 检查的 EPERM 可能不准。"
        )];
    }
    if let Some(rest) = d.strip_prefix("The process limit could not be read: ") {
        return vec![format!("读不到进程的锁定内存上限：{rest}")];
    }
    if let Some(rest) = d.strip_prefix("The kernel reports bpf_jit_enable=") {
        return vec![format!("内核报告 bpf_jit_enable={}", rest.trim_end_matches('.'))];
    }
    if let Some(rest) = d
        .strip_prefix("The interface is absent. Android hotspot interfaces may exist only while tethering is enabled: ")
    {
        return vec![format!("网卡不存在（安卓热点网卡只在开热点时出现）：{rest}")];
    }
    if let Some(rest) = d.strip_prefix("The interface is absent: ") {
        return vec![format!("网卡不存在：{rest}")];
    }
    if let Some(rest) = d.strip_prefix("The interface uses supported ") {
        return vec![format!("网卡链路封装受支持：{}", rest.trim_end_matches('.'))];
    }
    if let Some(rest) = d.strip_prefix("Could not inspect qdiscs: ") {
        return vec![format!("读不到网卡排队规则：{rest}")];
    }
    if let Some(rest) = d.strip_prefix("local cgroup mode requires a visible cgroup v2 mount: ") {
        return vec![format!("本机 cgroup 方式需要可见的 cgroup v2 挂载：{rest}")];
    }
    for (en, zh) in [
        (" use the selected cgroup v2 socket-address hooks; cgroup path and attachment are verified during startup.", "使用所选 cgroup v2 套接字地址钩子；cgroup 路径与挂载在启动时验证。"),
        (" use the default-interface egress classifier and internal delivery veth; TC attachment and veth creation are verified during startup.", "使用默认网卡出方向分类器与内部投递 veth；TC 挂载与 veth 创建在启动时验证。"),
    ] {
        if let Some(p) = d.strip_suffix(en) {
            return vec![format!("{}{zh}", p.replace(" and ", "/"))];
        }
    }
    vec![format!("核心原文：{d}")]
}

fn reason_zh(r: &str) -> Option<&'static str> {
    Some(match r {
        "not_permitted" => "权限不足，请检查 Root 授权和系统安全策略。",
        "unsupported" => "内核不支持所需能力，请核对内核配置或更换支持的内核。",
        "temporarily_unavailable" => "所需接口或资源暂未就绪，请就绪后重新检测。",
        "verifier_rejected" => "内核拒绝加载 eBPF 程序，请结合核心日志排查。",
        "attach_conflict" => "存在挂载或资源冲突，请检查其他接管程序。",
        _ => return None,
    })
}

/// Why an item is still unconfirmed and how the user checks it by hand.
fn self_check(f: &ProbeFinding, core_cmd: &str) -> String {
    match f.feature.as_str() {
        "BPF JIT" => "自查：MT 终端先 su，再执行 cat /proc/sys/net/core/bpf_jit_enable（1 或 2 为已开启）；读不到时多数内核默认已开启 JIT，不影响使用。".into(),
        "process cgroup v2 path" => "自查：su 后执行 cat /proc/self/cgroup，看有没有以 0:: 开头的一行；也可以在设置里填写 cgroup 路径。".into(),
        "locked-memory limit" => "自查：su 后执行 ulimit -l（unlimited 为正常）。".into(),
        _ => format!(
            "自查：MT 终端先 su，再执行 {core_cmd} 查看这一项的原文；EPERM / EACCES 多为 SELinux 或 Root 授权拦截，可对照核心日志。"
        ),
    }
}

fn kc_line(name: &str, k: &Kc, facts: &HostFacts) -> String {
    match k {
        Kc::On(v) => format!("{name}={v}：已开启（/proc/config.gz 实测）"),
        Kc::Off => format!("{name}：未开启（/proc/config.gz 实测）"),
        Kc::Unknown => format!("{name}：无法读取内核配置（{}）", facts.kconfig_why),
    }
}

/// "TC namespace isolation" measured: Pass / Fail / Startup with the lines saying what was read.
fn namespace_item(facts: &HostFacts) -> (St, Vec<String>) {
    let mut lines =
        vec!["套接字分配（本机/共享的 socket_assign）把数据包经私有网络命名空间里的 veth 交给核心，因此是必要项。"
            .to_string()];
    let mut fail = false;
    let mut unknown: Vec<&str> = Vec::new();
    // CONFIG_NET_NS: the config, else /proc/self/ns/net (listed only with CONFIG_NET_NS)
    match (facts.kc("CONFIG_NET_NS"), facts.netns) {
        (Kc::On(v), _) => lines.push(format!("CONFIG_NET_NS={v}：已开启（/proc/config.gz 实测）")),
        (Kc::Off, _) => {
            fail = true;
            lines.push("CONFIG_NET_NS：未开启（/proc/config.gz 实测）".into());
        }
        (Kc::Unknown, Some(true)) => lines.push("CONFIG_NET_NS：已开启（/proc/self/ns/net 存在，实测）".into()),
        (Kc::Unknown, Some(false)) => {
            fail = true;
            lines.push("CONFIG_NET_NS：未开启（/proc/self/ns/net 不存在，实测）".into());
        }
        (Kc::Unknown, None) => {
            unknown.push("CONFIG_NET_NS");
            lines.push(kc_line("CONFIG_NET_NS", &Kc::Unknown, facts));
        }
    }
    let veth = facts.kc("CONFIG_VETH");
    match veth {
        Kc::Off => fail = true,
        Kc::Unknown => unknown.push("CONFIG_VETH"),
        Kc::On(_) => {}
    }
    lines.push(kc_line("CONFIG_VETH", &veth, facts));
    for (bit, name) in [(CAP_SYS_ADMIN, "CAP_SYS_ADMIN"), (CAP_NET_ADMIN, "CAP_NET_ADMIN")] {
        match facts.cap(bit) {
            Some(true) => lines.push(format!("{name}：具备（concordd 的 CapEff 实测，核心以同一 Root 身份启动）")),
            Some(false) => {
                fail = true;
                lines.push(format!("{name}：缺少（concordd 的 CapEff 实测），请检查 Root 授权"));
            }
            None => {
                unknown.push(name);
                lines.push(format!("{name}：读不到 /proc/self/status 的 CapEff"));
            }
        }
    }
    let st = if fail {
        St::Fail
    } else if unknown.is_empty() {
        lines.push("命名空间与 veth 的实际创建、重入在服务启动时完成；这里已确认其前提。".into());
        St::Pass
    } else {
        lines.push(format!(
            "{} 在预检阶段无法读取，改由服务启动时实际创建来验证（不算必要项缺失）。自查：MT 终端先 su，再执行 zcat /proc/config.gz | grep -E 'CONFIG_(NET_NS|VETH)='，两项为 y 或 m 即可。",
            unknown.join("、")
        ));
        St::Startup
    };
    (st, lines)
}

fn is_artifact_object_load(f: &ProbeFinding) -> bool {
    f.feature.starts_with("selected ") && f.detail.contains("not built into this binary")
}

/// One finding read by concordd.
pub fn item(f: &ProbeFinding, facts: &HostFacts, core_cmd: &str) -> Item {
    let required = f.importance != "performance";
    let mut it = Item {
        st: St::from_core(&f.status),
        required,
        scope: probe_scope(&f.scope).to_string(),
        title: title_zh(&f.feature),
        lines: Vec::new(),
        adjusted: false,
    };
    if f.feature == "TC namespace isolation" && f.status != "FAIL" {
        let (st, lines) = namespace_item(facts);
        it.st = st;
        it.lines = lines;
        it.adjusted = true;
        return it;
    }
    if is_artifact_object_load(f) && f.status != "PASS" {
        it.st = St::Startup;
        it.adjusted = true;
        it.lines = detail_zh(f.detail.split(" Load failed: ").next().unwrap_or(""));
        it.lines.push(
            "当前核心的诊断命令没有内置 eBPF 程序对象，整体对象加载改由服务启动时验证（不是内核缺能力）；所需的程序类型与各辅助函数已在本次预检中逐项用最小程序实测加载。"
                .into(),
        );
        return it;
    }
    if f.status == "WARN" && (f.feature == "local TC interface" || f.feature == "downstream interface") {
        it.st = St::Info;
        it.adjusted = true;
        it.lines = detail_zh(&f.detail);
        return it;
    }
    if let Some(r) = reason_zh(&f.reason) {
        if it.st != St::Pass {
            it.lines.push(r.to_string());
        }
    }
    it.lines.extend(detail_zh(&f.detail));
    if it.st == St::Unknown {
        it.lines.push(self_check(f, core_cmd));
    }
    it
}

/// Whether reading the report needs the /proc facts (only then are they read).
pub fn needs_facts(r: &ProbeReport, ini: &Ini) -> bool {
    r.findings.iter().any(|f| f.feature == "TC namespace isolation") || fake6_view(ini).is_some()
}

/// The fake IPv6 section: (lines, notes that count as 注意事项).
pub fn fake6_lines(v: &Fake6View, facts: &HostFacts) -> (Vec<String>, Vec<String>) {
    let mut lines = Vec::new();
    let mut notes = Vec::new();
    if v.projected {
        lines.push("生效：是（已写入本机 eBPF 入站 local.fake6）".to_string());
    } else {
        let why = v.reason.clone().unwrap_or_else(|| "未写入 local.fake6".into());
        lines.push(format!("生效：否（{why}）"));
        notes.push(format!("假 IPv6 已开启但未生效：{why}"));
    }
    let kind = if is_ula(&v.addr) {
        "ULA 地址"
    } else if v.addr.starts_with("2001:db8:") {
        "文档前缀地址，应用会当作全局 IPv6"
    } else {
        "非 ULA 地址"
    };
    let src = if v.custom { "自定义 FAKE6" } else { "由 IPv6 优先级决定" };
    lines.push(format!("假地址：{}（{kind}，{src}）", v.addr));
    lines.push(format!("IPv6 优先级：{}", if v.prefer_ipv6 { "优先 IPv6" } else { "优先 IPv4" }));
    match facts.kc("CONFIG_DUMMY") {
        Kc::On(x) => lines.push(format!("dummy 网卡 concord6（CONFIG_DUMMY={x}）：内核支持（/proc/config.gz 实测）")),
        Kc::Off => {
            lines.push("dummy 网卡 concord6（CONFIG_DUMMY）：内核未开启（/proc/config.gz 实测），假 IPv6 无法建立".into());
            notes.push("内核未开启 CONFIG_DUMMY，假 IPv6 不会生效".into());
        }
        Kc::Unknown => lines.push(format!(
            "dummy 网卡 concord6（CONFIG_DUMMY）：预检无法读取内核配置（{}），启动时创建 concord6 即验证；自查：su 后执行 ip -6 addr show dev concord6",
            facts.kconfig_why
        )),
    }
    if is_ula(&v.addr) {
        let head = if v.prefer_ipv6 {
            "注意：虽然 IPv6 优先级选了「优先 IPv6」，但自定义假地址是 ULA，效果等同「优先 IPv4」。"
        } else {
            "注意：假地址是 ULA（fc00::/7）。"
        };
        lines.push(format!(
            "{head}按 RFC 6724（安卓 bionic 同表：ULA 标签 13、优先级 3，IPv4 优先级 35），同时有 IPv4 和 IPv6 的目标（双栈网站、双栈 IPv6 节点域名）会走 IPv4，只有纯 IPv6 目标才走假 IPv6。要让双栈目标走 IPv6，请在「IPv6 优先级」选「优先 IPv6」（假地址 2001:db8:c0c0::1）。"
        ));
        notes.push("假 IPv6 为 ULA，双栈目标按 RFC 6724 走 IPv4".into());
    }
    lines.push(
        "说明：DNS 为 fake-ip 时，域名拿到的 IPv6 取决于核心是否配置了 IPv6 假地址段（fake-ip-range6）；没有时 AAAA 为空，应用对这些域名只会用 IPv4，假 IPv6 只影响拿到真实 IPv6 地址的流量。"
            .into(),
    );
    (lines, notes)
}

/// The panel text and verdict for a parsed report. `probe_err`: the command's error, if any;
/// `core_cmd`: the command a user runs to see the raw report.
pub fn view(
    r: &ProbeReport,
    probe_err: Option<&str>,
    facts: &HostFacts,
    fake6: Option<&Fake6View>,
    core_cmd: &str,
) -> View {
    let items: Vec<Item> = r.findings.iter().map(|f| item(f, facts, core_cmd)).collect();
    let adjusted = items.iter().any(|i| i.adjusted);
    let count = |st: St, req: Option<bool>| {
        items.iter().filter(|i| i.st == st && req.map_or(true, |q| i.required == q)).count() as i64
    };
    // the required counts: recomputed when concordd settled a finding, else the core's summary
    let s = &r.summary;
    let (req_fail, req_unknown) = if adjusted {
        (count(St::Fail, Some(true)), count(St::Unknown, Some(true)))
    } else {
        let f = s.required_failures.max(i64::from(r.result == "unsupported"));
        let u =
            if f > 0 { s.required_unknowns } else { s.required_unknowns.max(i64::from(r.result == "inconclusive")) };
        (f, u)
    };
    // the core exits non-zero exactly when it counts required issues (cmd_tools_ebpf.go
    // runEBPFStatus): that error says nothing the items do not; only an error without them does
    let core_issues = s.required_failures + s.required_unknowns > 0 || r.result != "preflight_passed";
    let err_explained = probe_err.is_none() || core_issues;
    let (fake6_lines, fake6_notes) = match fake6 {
        Some(v) => {
            let (l, n) = fake6_lines(v, facts);
            (Some(l), n)
        }
        None => (None, Vec::new()),
    };
    let (warn, unknown) = if adjusted || items.len() as i64 == s.pass + s.warn + s.fail + s.unknown {
        (count(St::Warn, None), count(St::Unknown, None))
    } else {
        (s.warn, s.unknown)
    };
    let verdict = if req_fail > 0 {
        Verdict::Unusable
    } else if req_unknown > 0 || !err_explained {
        // NetProxy host/ebpf.go:53-55: an inconclusive report or a failed command is not a pass
        Verdict::Inconclusive
    } else if warn > 0 || unknown > 0 || !fake6_notes.is_empty() {
        Verdict::UsableWithNotes
    } else {
        Verdict::Usable
    };
    let conclusion = match verdict {
        Verdict::Unusable => "不可用（当前检测范围缺少必要的 eBPF 能力，见「失败」项）".to_string(),
        Verdict::Usable => "可用（eBPF 能力预检通过）".to_string(),
        Verdict::Inconclusive => {
            let mut why = Vec::new();
            if req_unknown > 0 {
                let open: Vec<String> = items
                    .iter()
                    .filter(|i| i.required && i.st == St::Unknown)
                    .map(|i| format!("「{}」", i.title))
                    .collect();
                if open.is_empty() {
                    // the core's summary / result says so without naming the check
                    why.push(format!("{req_unknown} 项必要检查查不出（核心报告未列出是哪项，见核心原始报告）"));
                } else {
                    why.push(format!("必要检查{}查不出，见「未确认」项", open.join("")));
                }
            }
            if !err_explained {
                why.push("诊断命令未正常完成，见文末「诊断命令错误」".to_string());
            }
            format!("无法确认：{}；eBPF 能力检查未通过", why.join("；"))
        }
        Verdict::UsableWithNotes => {
            let mut why = Vec::new();
            if warn > 0 {
                why.push(format!("{warn} 项警告"));
            }
            let opt_unknown = unknown - req_unknown;
            if opt_unknown > 0 {
                why.push(format!("{opt_unknown} 项可选优化未确认"));
            }
            why.extend(fake6_notes.iter().cloned());
            format!("可用但有注意事项（{}）", why.join("；"))
        }
    };
    let mut b = String::new();
    let mut line = |s: String| {
        b.push_str(&s);
        b.push('\n');
    };
    line(format!("结论: {conclusion}"));
    line(format!("检测范围: {}", probe_scope(&r.mode)));
    if !r.kernel_release.is_empty() {
        line(format!("内核版本: {}", r.kernel_release));
    }
    if !r.architecture.is_empty() {
        line(format!("设备架构: {}", r.architecture));
    }
    let plane = |p: &str| match p {
        "cgroup" => "应用套接字（cgroup，兼容）",
        "packet_rewrite" => "数据包重写",
        "socket_assign" => "套接字分配",
        _ => "",
    };
    if !r.local_data_plane.is_empty() {
        line(format!("本机接管方式: {}", plane(&r.local_data_plane)));
    }
    if !r.shared_data_plane.is_empty() {
        line(format!("共享网络接管方式: {}", plane(&r.shared_data_plane)));
    }
    line(format!("网络协议: {}", r.network.join("/").to_uppercase()));
    line(format!("IPv6: {}", if r.ipv6 { "检测" } else { "不检测" }));
    let (pass, fail) = if adjusted { (count(St::Pass, None), count(St::Fail, None)) } else { (s.pass, s.fail) };
    line(String::new());
    line(format!(
        "检查统计: 通过 {pass} 项，警告 {warn} 项，失败 {fail} 项，未确认 {unknown} 项，需启动验证 {} 项，说明 {} 项",
        count(St::Startup, None),
        count(St::Info, None)
    ));
    let req_total = items.iter().filter(|i| i.required).count();
    if req_total > 0 {
        line(format!(
            "必要检查: 共 {req_total} 项，通过 {}，失败 {}，未确认 {}，需启动验证 {}",
            count(St::Pass, Some(true)),
            count(St::Fail, Some(true)),
            count(St::Unknown, Some(true)),
            count(St::Startup, Some(true))
        ));
    }
    let mut shown: Vec<&Item> = items.iter().filter(|i| i.st != St::Pass).collect();
    shown.sort_by_key(|i| (i.st, !i.required));
    for i in shown {
        let importance = if i.required { "必要能力" } else { "可选性能优化" };
        let label = if i.st == St::Info { "非检查项" } else { importance };
        line(String::new());
        line(format!("{} · {} · {label}", i.st.label(), i.scope));
        line(i.title.clone());
        for l in &i.lines {
            line(l.clone());
        }
    }
    let passed_required: Vec<&str> =
        items.iter().filter(|i| i.required && i.st == St::Pass).map(|i| i.title.as_str()).collect();
    if !passed_required.is_empty() {
        line(String::new());
        line(format!("已通过的必要检查（{} 项）: {}", passed_required.len(), passed_required.join("、")));
    }
    if let Some(l) = fake6_lines {
        line(String::new());
        line("假 IPv6（IPV6_FAKE=1）".into());
        for x in l {
            line(x);
        }
    }
    if let Some(e) = probe_err {
        if !err_explained {
            line(String::new());
            line(format!("诊断命令错误: {e}"));
        }
    }
    line(String::new());
    let artifact = r.findings.iter().any(is_artifact_object_load);
    if r.exact_object_load && !artifact {
        line("已检查所选 eBPF 程序能否加载，尚未验证实际挂载与网络接管。".into());
    } else {
        line("本次已实测内核能力（最小程序加载、套接字选项、内核配置与权限），完整程序加载、实际挂载与网络接管在服务启动时验证。".into());
    }
    let text = b.trim().to_string();
    let passed = req_fail == 0 && req_unknown == 0 && err_explained;
    debug_assert_eq!(passed, matches!(verdict, Verdict::Usable | Verdict::UsableWithNotes));
    View { items, verdict, passed, text }
}

/// The core's effective IPv6 (settings::core_ipv6) as a line after the report's `IPv6:` line.
pub fn with_core_ipv6(text: &str, opt: &str, ini: &Ini) -> String {
    let (eff, forced) = crate::settings::core_ipv6(opt, ini);
    let l = match (eff, forced) {
        (true, true) => "核心 IPv6: 开启（已由 eBPF IPv6 接管开启，覆写里的 IPv6 开关不起作用）".to_string(),
        (true, false) => "核心 IPv6: 开启（覆写 → IPv6）".to_string(),
        _ => "核心 IPv6: 关闭".to_string(),
    };
    let mut out = Vec::new();
    let mut done = false;
    for line in text.split('\n') {
        out.push(line.to_string());
        if !done && line.starts_with("IPv6: ") {
            out.push(l.clone());
            done = true;
        }
    }
    if !done {
        out.push(l);
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ebpf_config::diagnostic::parse_probe_report;

    fn facts_ok() -> HostFacts {
        HostFacts {
            kconfig: Some(parse_kconfig("CONFIG_NET_NS=y\nCONFIG_VETH=y\nCONFIG_DUMMY=y\n# CONFIG_X is not set\n")),
            kconfig_why: String::new(),
            netns: Some(true),
            cap_eff: Some(0x000001ff_ffffffff),
        }
    }

    fn finding(status: &str, scope: &str, importance: &str, feature: &str, detail: &str) -> String {
        format!(
            r#"{{"status":"{status}","scope":"{scope}","importance":"{importance}","feature":"{feature}","detail":"{detail}"}}"#
        )
    }

    /// The r11 phone's report (5.15.119-android13, arm64, local + shared socket_assign, IPv6):
    /// 46 PASS (two shown here), the three warnings and the one required UNKNOWN the user saw.
    fn device_report(extra: &str) -> ProbeReport {
        let mut f = vec![
            finding("PASS", "common", "required", "BPF map type Array", "Stores runtime controls."),
            finding("PASS", "common", "required", "bpf_sk_assign for SchedCLS", "Assigns packets to transparent TCP and UDP sockets without rewriting tuples."),
            finding("WARN", "common", "required", "TC namespace isolation", "Socket assignment needs CONFIG_NET_NS, CONFIG_VETH, CAP_SYS_ADMIN for unshare/setns, and CAP_NET_ADMIN for veth/routes/transparent sockets. Creation and reentry are verified at startup; no netkit, redirect_peer or TCX requirement is added."),
            finding("WARN", "local", "performance", "local TC interface", "No --local-interface was supplied; default-interface selection and internal delivery-veth setup remain startup-only checks."),
            finding("WARN", "shared", "performance", "downstream interface", "Pass --interface with one configured shared.interface value to validate its TC framing."),
            finding("UNKNOWN", "tc", "required", "selected TC eBPF object", "Loads the generated TC programs and their real map specifications without attaching a classifier. Load failed: the eBPF objects are not built into this binary"),
        ];
        if !extra.is_empty() {
            f.push(extra.to_string());
        }
        parse_probe_report(&format!(
            r#"{{"platform":"android","kernel_release":"5.15.119-android13","architecture":"arm64","mode":"all","local_data_plane":"socket_assign","shared_data_plane":"socket_assign","network":["tcp","udp"],"ipv6":true,"findings":[{}],"preflight":true,"exact_object_load":true,"summary":{{"pass":46,"warn":3,"fail":0,"unknown":1,"required_failures":0,"required_unknowns":1,"required_issues":1}},"result":"inconclusive"}}"#,
            f.join(",")
        ))
        .unwrap()
    }

    const CORE_ERR: &str = "exit status 1: eBPF kernel capability probe found 1 required issue(s): eBPF capability UNKNOWN: selected TC eBPF object (...)";

    /// The user's case: the one UNKNOWN is this build's object-less `tools ebpf status`, the TC
    /// warnings are settled by concordd (namespace prerequisites measured) or only notes; the
    /// conclusion is a definite 可用 and the API answers ok.
    #[test]
    fn device_report_is_usable_with_socket_assign() {
        let v = view(&device_report(""), Some(CORE_ERR), &facts_ok(), None, "concord tools ebpf status");
        assert_eq!(v.verdict, Verdict::Usable, "{}", v.text);
        assert!(v.passed);
        let t = &v.text;
        assert!(t.starts_with("结论: 可用（eBPF 能力预检通过）"), "{t}");
        assert!(!t.contains("尚不能判断") && !t.contains("诊断命令错误"), "{t}");
        assert!(t.contains("需启动验证 · 网卡接管（TC） · 必要能力\n所选 TC eBPF 程序对象加载"), "{t}");
        assert!(t.contains("说明 · 本机应用流量 · 非检查项\n本机出口网卡\n没有指定本机出口网卡"), "{t}");
        assert!(t.contains("说明 · 热点与共享网络 · 非检查项\n共享（热点）网卡"), "{t}");
        assert!(t.contains("TC 私有网络命名空间与 veth"), "{t}");
        assert!(t.contains("必要检查: 共 4 项，通过 3，失败 0，未确认 0，需启动验证 1"), "{t}");
        // no English finding text reaches the panel
        for en in ["Socket assignment needs", "No --local-interface", "Pass --interface", "not built into"] {
            assert!(!t.contains(en), "{en}: {t}");
        }
        let ns = v.items.iter().find(|i| i.title == "TC 私有网络命名空间与 veth").unwrap();
        assert_eq!(ns.st, St::Pass);
        assert!(ns.lines.iter().any(|l| l.starts_with("CONFIG_VETH=y：已开启")), "{:?}", ns.lines);
    }

    /// socket_assign: the TC notes (local TC interface, downstream interface) never move the
    /// conclusion, and an unreadable kernel config leaves the namespace check to startup, not to
    /// 未确认.
    #[test]
    fn socket_assign_tc_items_do_not_change_the_conclusion() {
        let mut facts = HostFacts { netns: Some(true), cap_eff: Some(u64::MAX), ..HostFacts::default() };
        facts.kconfig_why = "内核没有提供 /proc/config.gz（未开启 CONFIG_IKCONFIG_PROC）".into();
        let v = view(&device_report(""), Some(CORE_ERR), &facts, None, "c");
        assert_eq!(v.verdict, Verdict::Usable, "{}", v.text);
        let ns = v.items.iter().find(|i| i.title == "TC 私有网络命名空间与 veth").unwrap();
        assert_eq!(ns.st, St::Startup);
        assert!(ns.lines.iter().any(|l| l.contains("zcat /proc/config.gz")), "{:?}", ns.lines);
        assert!(v.items.iter().all(|i| i.st != St::Warn && i.st != St::Unknown));
    }

    #[test]
    fn missing_veth_is_unusable() {
        let mut facts = facts_ok();
        facts.kconfig = Some(parse_kconfig("CONFIG_NET_NS=y\n"));
        let v = view(&device_report(""), Some(CORE_ERR), &facts, None, "c");
        assert_eq!(v.verdict, Verdict::Unusable);
        assert!(!v.passed);
        assert!(v.text.starts_with("结论: 不可用"), "{}", v.text);
        assert!(v.text.contains("CONFIG_VETH：未开启（/proc/config.gz 实测）"), "{}", v.text);
        let mut facts = facts_ok();
        facts.cap_eff = Some(0);
        assert_eq!(view(&device_report(""), None, &facts, None, "c").verdict, Verdict::Unusable);
    }

    /// A required check the kernel really left open: a definite answer, with what, why and how.
    #[test]
    fn real_required_unknown_says_what_why_and_how() {
        let extra = finding(
            "UNKNOWN",
            "common",
            "required",
            "IPv6 original destination",
            "Receives the original destination of intercepted IPv6 UDP packets. Probe was inconclusive: setsockopt: permission denied",
        );
        let v = view(
            &device_report(&extra),
            Some(CORE_ERR),
            &facts_ok(),
            None,
            "/data/adb/concord/bin/concord tools ebpf status",
        );
        // NetProxy host/ebpf.go:53-55: not a pass (422); the text says which check is open
        assert_eq!(v.verdict, Verdict::Inconclusive, "{}", v.text);
        assert!(!v.passed);
        let t = &v.text;
        assert!(
            t.starts_with("结论: 无法确认：必要检查「IPv6 原始目的地址（IPV6_RECVORIGDSTADDR）」查不出，见「未确认」项；eBPF 能力检查未通过\n"),
            "{t}"
        );
        assert!(t.contains("未确认 · 基础能力 · 必要能力\nIPv6 原始目的地址（IPV6_RECVORIGDSTADDR）\n取得被接管 IPv6 UDP 包的原始目的地址。\n检测未得出结论，系统返回：setsockopt: permission denied\n自查：MT 终端先 su，再执行 /data/adb/concord/bin/concord tools ebpf status"), "{t}");
        assert!(!t.contains("尚不能判断"), "{t}");
    }

    fn fake6(ini: &str) -> Fake6View {
        fake6_view(&Ini::parse(ini)).unwrap()
    }

    #[test]
    fn fake6_prefer_ipv4_warns() {
        let f = fake6("IPV6_FAKE=1\nFAKE6_PREFER=ipv4\n");
        assert_eq!((f.projected, f.addr.as_str(), f.prefer_ipv6, f.custom), (true, "fd00:c0c0::1", false, false));
        let v = view(&device_report(""), Some(CORE_ERR), &facts_ok(), Some(&f), "c");
        assert_eq!(v.verdict, Verdict::UsableWithNotes);
        let t = &v.text;
        assert!(t.contains("假 IPv6（IPV6_FAKE=1）\n生效：是"), "{t}");
        assert!(t.contains("假地址：fd00:c0c0::1（ULA 地址，由 IPv6 优先级决定）\nIPv6 优先级：优先 IPv4"), "{t}");
        assert!(t.contains("CONFIG_DUMMY=y"), "{t}");
        assert!(t.contains("RFC 6724") && t.contains("请在「IPv6 优先级」选「优先 IPv6」"), "{t}");
        assert!(t.starts_with("结论: 可用但有注意事项（假 IPv6 为 ULA"), "{t}");
    }

    #[test]
    fn fake6_prefer_ipv6_has_no_warning() {
        let f = fake6("IPV6_FAKE=1\nFAKE6_PREFER=ipv6\n");
        assert_eq!(f.addr, "2001:db8:c0c0::1");
        let v = view(&device_report(""), Some(CORE_ERR), &facts_ok(), Some(&f), "c");
        assert_eq!(v.verdict, Verdict::Usable, "{}", v.text);
        assert!(!v.text.contains("RFC 6724"), "{}", v.text);
        assert!(v.text.contains("IPv6 优先级：优先 IPv6"), "{}", v.text);
        // a custom ULA FAKE6 under 优先 IPv6 still loses to IPv4: said so
        let f = fake6("IPV6_FAKE=1\nFAKE6_PREFER=ipv6\nFAKE6=fd12::5\n");
        assert!(f.custom && is_ula(&f.addr));
        let (lines, notes) = fake6_lines(&f, &facts_ok());
        assert!(lines.iter().any(|l| l.contains("效果等同「优先 IPv4」")), "{lines:?}");
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn fake6_not_projected_reasons() {
        assert!(fake6_view(&Ini::parse("IPV6_FAKE=0\n")).is_none());
        let f = fake6("IPV6_FAKE=1\nEBPF_LOCAL_ENABLED=0\n");
        assert!(!f.projected);
        let (lines, notes) = fake6_lines(&f, &facts_ok());
        assert!(lines[0].starts_with("生效：否（本机路径已关闭（EBPF_LOCAL_ENABLED=0）"), "{lines:?}");
        assert!(notes[0].starts_with("假 IPv6 已开启但未生效"), "{notes:?}");
        let f = fake6("IPV6_FAKE=1\nEBPF_LOCAL_IPV6=0\n");
        assert!(!f.projected);
        let (lines, _) = fake6_lines(&f, &facts_ok());
        assert!(lines[0].contains("EBPF_LOCAL_IPV6=0"), "{lines:?}");
        // no CONFIG_DUMMY: said, and counted as a note
        let mut facts = facts_ok();
        facts.kconfig = Some(parse_kconfig("CONFIG_NET_NS=y\nCONFIG_VETH=y\n"));
        let (lines, notes) = fake6_lines(&fake6("IPV6_FAKE=1\nFAKE6_PREFER=ipv6\n"), &facts);
        assert!(lines.iter().any(|l| l.contains("CONFIG_DUMMY）：内核未开启")), "{lines:?}");
        assert_eq!(notes, ["内核未开启 CONFIG_DUMMY，假 IPv6 不会生效"]);
    }

    /// Every fixed detail sentence the core's preflight can write has a Chinese text, and every
    /// feature kind a Chinese title.
    #[test]
    fn every_core_sentence_and_feature_is_translated() {
        let src = include_str!("../../core-ebpf/config/src/kernel_probe.rs");
        let body = src.split("// kernel_probe_render.go").next().unwrap();
        let mut n = 0;
        for lit in body.split('"').skip(1).step_by(2) {
            let first_upper = lit.chars().next().is_some_and(|c| c.is_ascii_uppercase());
            if first_upper && lit.ends_with('.') && !lit.contains('{') && !lit.contains("...") && lit.contains(' ') {
                assert!(sentence_zh(lit).is_some(), "untranslated: {lit}");
                n += 1;
            }
        }
        assert!(n > 80, "{n}");
        for f in [
            "TC namespace isolation",
            "route netlink access",
            "locked-memory limit",
            "BPF JIT",
            "LPM trie policy updates",
            "IPv6-only listeners",
            "selected TC eBPF object",
            "cgroup path",
        ] {
            assert_ne!(title_zh(f), f);
        }
        assert_eq!(title_zh("BPF map type LRUHash"), "BPF 映射类型：LRU 哈希映射（LRUHash）");
        assert_eq!(title_zh("bpf_sk_assign for SchedCLS"), "BPF 辅助函数 bpf_sk_assign（TC 分类器程序）");
        assert_eq!(title_zh("interface ap0"), "共享网卡 ap0");
        assert_eq!(
            detail_zh("Automatic adjustment left RLIMIT_MEMLOCK at soft=65536, hard=65536 bytes. Adjustment failed: x."),
            ["自动调整后锁定内存上限仍为 soft=65536, hard=65536 字节；按此计费的内核上，后续 BPF 检查的 EPERM 可能不准。"]
        );
        assert_eq!(detail_zh("something new"), ["核心原文：something new"]);
    }

    #[test]
    fn core_ipv6_line() {
        let t = "结论: 可用\nIPv6: 检测\n\n检查统计: x";
        let on = with_core_ipv6(t, "0", &Ini::parse("EBPF_LOCAL_ENABLED=1\nEBPF_LOCAL_IPV6=1\n"));
        assert_eq!(on, "结论: 可用\nIPv6: 检测\n核心 IPv6: 开启（已由 eBPF IPv6 接管开启，覆写里的 IPv6 开关不起作用）\n\n检查统计: x");
        let off =
            with_core_ipv6(t, "0", &Ini::parse("EBPF_LOCAL_ENABLED=1\nEBPF_LOCAL_IPV6=0\nEBPF_SHARED_ENABLED=0\n"));
        assert!(off.contains("\n核心 IPv6: 关闭\n"), "{off}");
        let own = with_core_ipv6(t, "1", &Ini::parse("EBPF_LOCAL_IPV6=0\nEBPF_SHARED_ENABLED=0\n"));
        assert!(own.contains("核心 IPv6: 开启（覆写 → IPv6）"), "{own}");
    }

    #[test]
    fn host_fact_parsers() {
        let k = parse_kconfig("# comment\nCONFIG_VETH=m\nCONFIG_CMDLINE=\"a=b\"\n# CONFIG_DUMMY is not set\n");
        let f = HostFacts { kconfig: Some(k), ..HostFacts::default() };
        assert_eq!(f.kc("CONFIG_VETH"), Kc::On("m".into()));
        assert_eq!(f.kc("CONFIG_DUMMY"), Kc::Off);
        assert_eq!(HostFacts::default().kc("CONFIG_VETH"), Kc::Unknown);
        assert_eq!(parse_cap_eff("Name:\tx\nCapEff:\t0000003fffffffff\n"), Some(0x3f_ffff_ffff));
        assert!(is_ula("fd00:c0c0::1") && is_ula("fc00::1") && !is_ula("2001:db8:c0c0::1"));
    }

    /// Review diag-1/2 (NetProxy host/ebpf.go:53-55): a required check left open, or a command
    /// error the report does not explain, is not a pass; and the conclusion never reads 可用 when
    /// the API answers 422: passed ⇔ the conclusion starts with 可用.
    #[test]
    fn inconclusive_is_not_a_pass_and_never_reads_usable() {
        let open = finding("UNKNOWN", "common", "required", "IPv6 original destination", "Probe was inconclusive: x");
        let opt = finding("UNKNOWN", "tc", "performance", "BPF JIT", "Probe was inconclusive: y");
        let fail = finding("FAIL", "common", "required", "BPF map type Hash", "Load failed: z");
        let mut no_caps = facts_ok();
        no_caps.cap_eff = Some(0);
        // (report, probe error, facts, expected verdict)
        let cases: Vec<(ProbeReport, Option<&str>, HostFacts, Verdict)> = vec![
            (device_report(""), Some(CORE_ERR), facts_ok(), Verdict::Usable),
            (device_report(&opt), Some(CORE_ERR), facts_ok(), Verdict::UsableWithNotes),
            (device_report(&open), Some(CORE_ERR), facts_ok(), Verdict::Inconclusive),
            (device_report(&open), None, facts_ok(), Verdict::Inconclusive),
            (device_report(&fail), Some(CORE_ERR), facts_ok(), Verdict::Unusable),
            (device_report(""), Some(CORE_ERR), no_caps, Verdict::Unusable),
        ];
        for (r, err, facts, want) in cases {
            let v = view(&r, err, &facts, None, "c");
            assert_eq!(v.verdict, want, "{}", v.text);
            let head = v.text.lines().next().unwrap();
            assert_eq!(v.passed, head.starts_with("结论: 可用"), "{head}");
            assert_eq!(v.passed, matches!(want, Verdict::Usable | Verdict::UsableWithNotes), "{head}");
            if want == Verdict::Inconclusive {
                assert!(
                    head.starts_with("结论: 无法确认：必要检查「IPv6 原始目的地址（IPV6_RECVORIGDSTADDR）」查不出"),
                    "{head}"
                );
                assert!(!head.contains("可用"), "{head}");
            }
        }
        // the core's own `inconclusive` with no finding named: still not a pass, and says so
        let r = parse_probe_report(&crate::ebpfdiag::tests::go_report("inconclusive")).unwrap();
        let v = view(&r, Some("exit status 1"), &HostFacts::default(), None, "c");
        assert_eq!((v.verdict, v.passed), (Verdict::Inconclusive, false), "{}", v.text);
        assert!(v.text.starts_with("结论: 无法确认：1 项必要检查查不出（核心报告未列出是哪项"), "{}", v.text);
        // a passed report with a command error it does not explain (NetProxy :53 probeErr != nil)
        let r = parse_probe_report(&crate::ebpfdiag::tests::go_report("preflight_passed")).unwrap();
        let v = view(&r, Some("exit status 2: boom"), &HostFacts::default(), None, "c");
        assert_eq!((v.verdict, v.passed), (Verdict::Inconclusive, false), "{}", v.text);
        assert!(
            v.text.starts_with("结论: 无法确认：诊断命令未正常完成，见文末「诊断命令错误」；eBPF 能力检查未通过"),
            "{}",
            v.text
        );
        assert!(v.text.contains("诊断命令错误: exit status 2: boom"), "{}", v.text);
    }
}
