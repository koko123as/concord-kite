import { useEffect, useRef, useState } from 'preact/hooks';
import { EBPF_PRECHECK_NOTE, ebpfDiagnostics, getJson, type WifiPolicyStatus, getText, post, postText, setToken, type UpdateCheck, type UpdatePart, upgradeApplied, upgradeModule, upgradeProgress, type UpgradeJob, UPGRADE_STEPS, UPGRADE_WAIT_MS } from '../api';
import { refreshStatus, useRunning } from '../data';
import { back, go } from '../router';
import { getState, run, runOr, setState, setTheme, toast, usePending, useStore, type ThemeMode } from '../store';
import { saveOptions, useOptions, useSettings } from '../settings';
import { Button, confirmDialog, Empty, inputDialog, ListItem, optionsSheet, Page, Section, Segmented, Spinner, SwitchItem } from '../ui/kit';
import { MODE_NAMES } from './dashboard';
import { Providers } from './proxies';
import { Access } from './access';
import { Logs } from './logs';
import { Requests, RulesView } from './requests';
import { Resources } from './resources';
// (own line, away from the '../api' import above so edits of that line on other branches merge)
import { applyFailed, runLimitFor } from '../api';
// (own line, r14 f4: the settings rows' busy check)
import { getState } from '../store';

// ---------------------------------------------------------------- tools list (FlClash's ToolsView)
export function Tools() {
  const st = useStore((s) => s.status);
  const logout = async () => {
    if (!(await confirmDialog({ title: '退出登录', message: '清除这个浏览器里保存的面板密码？', confirmText: '退出' }))) return;
    setToken('');
    setState({ auth: 'login', status: null });
  };
  return (
    <Page title="工具">
      <Section>
        <ListItem icon="requests" title="请求" chevron onClick={() => go('tools', 'requests')} />
        <ListItem icon="rule" title="规则" chevron onClick={() => go('tools', 'rules')} />
        <ListItem icon="resources" title="资源" chevron onClick={() => go('tools', 'resources')} />
        <ListItem icon="logs" title="日志" chevron onClick={() => go('tools', 'logs')} />
      </Section>
      <Section title="内核">
        <ListItem icon="key" title="网络" chevron onClick={() => go('tools', 'network')} />
        <ListItem icon="dns" title="DNS" chevron onClick={() => go('tools', 'dns')} />
        <ListItem icon="apps" title="访问控制" chevron onClick={() => go('tools', 'access')} />
        <ListItem icon="puzzle" title="覆写" chevron onClick={() => go('tools', 'override')} />
      </Section>
      <Section title="设置">
        <ListItem icon="brush" title="主题" chevron onClick={() => go('tools', 'theme')} />
        <ListItem icon="settings" title="常规" chevron onClick={() => go('tools', 'general')} />
        <ListItem icon="update" title="更新" chevron onClick={() => go('tools', 'update')} />
      </Section>
      <Section title="其他">
        <ListItem icon="activity" title="诊断" chevron onClick={() => go('tools', 'diag')} />
        <ListItem icon="shield" title="eBPF 诊断" chevron onClick={() => go('tools', 'ebpf')} />
        <ListItem icon="terminal" title="模块日志" chevron onClick={() => go('tools', 'modlogs')} />
        <ListItem icon="info" title="关于" value={st?.version?.replace(/^v[\d.]+\+\d+-/, '') || ''} chevron onClick={() => go('tools', 'about')} />
        <ListItem icon="logout" title="退出登录" onClick={logout} />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- setting rows
/** r14 A4-4: a settings or options save is running now (the dialog may have been open before it) */
const busySaving = () => {
  const p = getState().pending;
  const b = p.includes('正在保存设置') || p.includes('正在保存覆写');
  if (b) toast('正在保存其他设置，请稍后再试', 'error');
  return b;
};
function useBool(k: string) {
  const { get, save, s } = useSettings();
  return { value: get(k) === '1', set: (v: boolean) => save(k, v ? '1' : '0'), ready: !!s };
}

function Bool(props: { k: string; title: string; sub?: string; icon?: string; disabled?: boolean }) {
  const b = useBool(props.k);
  const saving = usePending().includes('正在保存设置');
  return <SwitchItem icon={props.icon} title={props.title} subtitle={props.sub} value={b.value} onChange={b.set} disabled={!b.ready || saving || props.disabled} />;
}

function TextSetting(props: { k: string; title: string; icon?: string; sub?: string; hint?: string; validate?: (v: string) => string; mono?: boolean; multiline?: boolean; keepSpaces?: boolean }) {
  const { get, save, s } = useSettings();
  // r14 A4-4: no second settings save while one runs (its POST waited 20 s for the lock, then 409)
  const saving = usePending().includes('正在保存设置');
  const v = get(props.k);
  const edit = async () => {
    const n = await inputDialog({ title: props.title, label: props.k, value: v, hint: props.hint, validate: props.validate, mono: props.mono, multiline: props.multiline });
    if (n === undefined || n.trim() === v || busySaving()) return;
    // keepSpaces: the spaces inside a quoted value are part of it (Wi-Fi names)
    save(props.k, props.keepSpaces ? n.trim() : n.trim().replace(/\s+/g, ' '));
  };
  return <ListItem icon={props.icon} title={props.title} subtitle={props.sub ?? (v || '（空）')} chevron disabled={!s || saving} onClick={edit} />;
}

// DNS_UPSTREAMS (P1, docs/interface-sweep.md): empty allowed, as concordd (settings.rs Ipv4List,
// after NetProxy: no floor on DNS servers); each entry a dotted quad 0-255 without leading zeros,
// the same check as Rust's Ipv4Addr there
const octet = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const ipv4re = new RegExp(`^${octet}(\\.${octet}){3}$`);
const ipv4list = (v: string) => (!v.trim() || v.trim().split(/ +/).every((x) => ipv4re.test(x)) ? '' : '空格分隔的 IPv4 地址');
/** Rust char::is_whitespace (Unicode White_Space), as wifidirect.rs parse_ssids uses. */
const WS = /[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;
/** Wi-Fi name list (WIFI_BLACKLIST / WIFI_WHITELIST, settings.def type ssids), split exactly as
 * concordd wifidirect.rs::parse_ssids: whitespace separated; a word starting with a single quote
 * runs to a quote followed by whitespace or the end (so `Bob's` stays one word, `'' ` is empty and
 * dropped); null when that closing quote is missing. */
function parseSsids(raw: string): string[] | null {
  const c = Array.from(raw);
  const sp = (x: string | undefined) => x !== undefined && WS.test(x);
  const out: string[] = [];
  let i = 0;
  while (i < c.length) {
    if (sp(c[i])) {
      i++;
      continue;
    }
    let name: string;
    if (c[i] === "'") {
      const start = i + 1;
      let j = start;
      for (;;) {
        if (j >= c.length) return null;
        if (c[j] === "'" && (j + 1 === c.length || sp(c[j + 1]))) break;
        j++;
      }
      name = c.slice(start, j).join('');
      i = j + 1;
    } else {
      const start = i;
      while (i < c.length && !sp(c[i])) i++;
      name = c.slice(start, i).join('');
    }
    if (name) out.push(name);
  }
  return out;
}
const utf8len = (x: string) => new TextEncoder().encode(x).length;
/** concordd wifidirect.rs::validate: no " ` $ \ or control characters (Rust char::is_control =
 * Unicode Cc), at most 1024 bytes, quotes closed, every name at most 32 bytes. */
const ssids = (v: string) => {
  // eslint-disable-next-line no-control-regex
  if (/["`$\\\u0000-\u001f\u007f-\u009f]/.test(v)) return '含不允许的字符（引号、反引号、$、反斜杠或控制字符）';
  if (utf8len(v) > 1024) return '太长（最多 1024 字节）';
  const names = parseSsids(v);
  if (!names) return "单引号没有闭合（含空格的名称写成 'My Wi-Fi'）";
  const long = names.find((x) => utf8len(x) > 32);
  return long ? `「${long}」超过 32 字节，不是有效的 Wi-Fi 名称` : '';
};

// ---------------------------------------------------------------- network (eBPF inbound, schema 6)
// Keys: files/scripts/settings.def (schema 6). Layout follows NetProxy manager inbound / wifi pages:
// two paths (本机 local / 共享 shared), each with enabled, data plane, DNS mode, IPv6, bypass.
const DNS_OPTS = [
  { value: 'hijack', label: '劫持', sub: '所有 53 端口 DNS 交给核心' },
  { value: 'respect_policy', label: '遵循策略', sub: '只劫持会被接管的 DNS（实际模式为直连时临时关闭）' },
  { value: 'off', label: '关闭', sub: '不劫持 DNS' },
];
// EBPF_FAKEIP_ICMP (settings.def enum:off/reply, default off; the listener's fakeip-icmp, NetProxy
// ebpf.go:21-23). reply: PrepareTC loads the embedded ICMP echo-reply responder (sing-ebpf 57b271b
// tc.go:480-487; a build without icmp_echo_reply.o refuses with ICMP_ECHO_REPLY_UNAVAILABLE)
const FAKEIP_ICMP_OPTS = [
  { value: 'off', label: '关闭（推荐）', sub: '对 FakeIP 地址的 ping 照常交给核心，不在 eBPF 层应答' },
  { value: 'reply', label: '本机回应', sub: '在 eBPF 层直接回应对 FakeIP 地址的 ping。需要 TC 数据面（本机 socket_assign 或开启共享）和 FakeIP 网段' },
];
const LOCAL_PLANE_OPTS = [
  { value: 'socket_assign', label: 'socket_assign（推荐）', sub: 'TC 层直接分配给核心套接字' },
  { value: 'cgroup', label: 'cgroup', sub: '手动兼容选择，不会自动回退' },
];
const SHARED_PLANE_OPTS = [
  { value: 'socket_assign', label: 'socket_assign（推荐）', sub: 'TC 层直接分配给核心套接字' },
  { value: 'packet_rewrite', label: 'packet_rewrite', sub: '手动兼容选择，不会自动回退' },
];
const ROOT_OPTS = [
  { value: 'include', label: '接管', sub: 'Root（UID 0）进程也走代理；空白名单时只接管 Root' },
  { value: 'exclude', label: '排除', sub: 'Root 进程始终直连' },
  { value: 'default', label: '默认', sub: '不单独处理 Root，跟随分应用名单' },
];
const WIFI_MODE_OPTS = [
  { value: 'blacklist', label: '黑名单', sub: '连上名单里的 Wi-Fi 时切到直连' },
  { value: 'whitelist', label: '白名单', sub: '只有名单里的 Wi-Fi 保持代理，其余 Wi-Fi 切到直连' },
];

/** status.wifiPolicy as one line: what concordd's last pass saw and did. */
export function wifiPolicyText(w: WifiPolicyStatus | null | undefined): string {
  if (!w) return '等待模块报告';
  if (!w.enabled) return '未开启';
  const list = w.mode === 'whitelist' ? '白名单' : '黑名单';
  const where = w.wifi === false ? '当前非 Wi-Fi 网络' : w.ssid ? `Wi-Fi「${w.ssid}」` : '当前 Wi-Fi（名称未知）';
  const act = w.active ? '实际模式已切到直连' : `使用默认模式${w.defaultMode ? `「${MODE_NAMES[w.defaultMode] || w.defaultMode}」` : ''}`;
  return `${list}：${where}，${act}${w.note ? `。${w.note}` : ''}`;
}

function WifiPolicyState() {
  const running = useRunning();
  const w = useStore((s) => s.status?.wifiPolicy);
  if (!running || w === undefined) return null;
  return <ListItem title="状态" subtitle={wifiPolicyText(w)} />;
}

/** An enum key of settings.def shown as one row with an options sheet. */
export function EnumSetting(props: { k: string; title: string; sub?: string; options: { value: string; label: string; sub?: string }[]; fallback: string; disabled?: boolean }) {
  const { get, save, s } = useSettings();
  const saving = usePending().includes('正在保存设置');
  const v = get(props.k) || props.fallback;
  const cur = props.options.find((o) => o.value === v);
  const pick = async () => {
    const n = await optionsSheet({ title: props.title, options: props.options, value: v });
    if (n && n !== v) save(props.k, n);
  };
  return <ListItem title={props.title} subtitle={props.sub} value={cur ? cur.label.replace('（推荐）', '') : v} chevron disabled={!s || saving || props.disabled} onClick={pick} />;
}

// optional lists (settings.def default ""): an empty value clears the key, as concordd accepts it
// (settings.rs validate: cidrs / ports / portranges / macs / ifnames split on whitespace)
const optional = (check: (v: string) => string) => (v: string) => (v.trim() ? check(v) : '');
const cidrs = optional((v) => (v.trim().split(/\s+/).every((x) => /^[0-9A-Fa-f:.]+\/\d{1,3}$/.test(x)) ? '' : '空格分隔的 CIDR，例如 10.0.0.0/8 fd00::/8'));
const ports = optional((v) => (v.trim().split(/\s+/).every((x) => /^\d{1,5}$/.test(x) && +x > 0 && +x < 65536) ? '' : '空格分隔的端口 1–65535'));
const portRanges = optional((v) => (v.trim().split(/\s+/).every((x) => /^\d{1,5}:\d{1,5}$/.test(x)) ? '' : '空格分隔的端口范围，例如 1000:2000'));
const macs = optional((v) => (v.trim().split(/\s+/).every((x) => /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(x)) ? '' : '空格分隔的 MAC 地址'));
const exactIfaces = optional((v) => (/^[A-Za-z0-9._ -]+$/.test(v) ? '' : '空格分隔的网卡精确名（不支持通配），例如 wlan2'));
// r14 A4-2: with the shared path on, at least one interface (NetProxy inbound/ebpf.go:47-49; an
// empty list is empty, not wlan2, concordd settings.rs empty_is_value)
const sharedIfaces = (v: string) => (v.trim() ? exactIfaces(v) : '启用共享网络时至少需要一个下游接口；不想接管请关闭「接管共享流量」');

function NetworkPage() {
  const { get } = useSettings();
  const localOn = get('EBPF_LOCAL_ENABLED') === '1';
  const sharedOn = get('EBPF_SHARED_ENABLED') === '1';
  return (
    <Page title="网络" sub>
      <Section title="本机" icon="shield" footer="本机应用的流量由核心内的 eBPF 入站接管；修改后重新生成配置并重载核心，已有连接可能中断。">
        <Bool k="EBPF_LOCAL_ENABLED" title="接管本机流量" />
        <EnumSetting k="EBPF_LOCAL_DATA_PLANE" title="数据面" options={LOCAL_PLANE_OPTS} fallback="socket_assign" disabled={!localOn} />
        <EnumSetting k="EBPF_LOCAL_DNS_MODE" title="DNS 模式" options={DNS_OPTS} fallback="respect_policy" disabled={!localOn} />
        <Bool k="EBPF_LOCAL_IPV6" title="IPv6" sub="同时接管 IPv6" disabled={!localOn} />
        <Bool k="EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS" title="绕过私有地址" disabled={!localOn} />
        <Bool k="EBPF_LOCAL_BYPASS_CN" title="绕过中国大陆 IP" sub="在 eBPF 层直连 CN IP，不进核心" disabled={!localOn} />
        <EnumSetting k="ROOT_POLICY" title="Root 进程" options={ROOT_OPTS} fallback="include" disabled={!localOn} />
        <TextSetting k="EBPF_LOCAL_BYPASS_RULE_SET" title="额外绕过规则集" hint="空格分隔的 rule-providers 名（只取其中目的 IP CIDR）" mono />
        <TextSetting k="EBPF_LOCAL_BYPASS_EXCLUDE" title="绕过排除" hint="空格分隔的 CIDR：即使在绕过名单里也接管" validate={cidrs} mono />
        <TextSetting k="EBPF_LOCAL_BYPASS_PORT" title="绕过端口" validate={ports} mono />
        <TextSetting k="EBPF_LOCAL_BYPASS_PORT_RANGE" title="绕过端口范围" validate={portRanges} mono />
      </Section>
      <Section title="共享（热点 / USB）" icon="hotspot" footer="共享给其他设备的网络。关闭时保留全部偏好，运行时只写 enabled: false。">
        <Bool k="EBPF_SHARED_ENABLED" title="接管共享流量" />
        <TextSetting k="EBPF_SHARED_INTERFACE" title="共享网卡" hint="空格分隔的精确网卡名，不要填上网网卡 wlan0" validate={sharedOn ? sharedIfaces : exactIfaces} mono />
        <Bool k="EBPF_SHARED_ALLOW_DEFAULT_UPSTREAM_INTERFACE" title="允许默认上联网卡" sub="共享网卡同时是默认出口时也接管" disabled={!sharedOn} />
        <EnumSetting k="EBPF_SHARED_DATA_PLANE" title="数据面" options={SHARED_PLANE_OPTS} fallback="socket_assign" disabled={!sharedOn} />
        <EnumSetting k="EBPF_SHARED_DNS_MODE" title="DNS 模式" options={DNS_OPTS} fallback="hijack" disabled={!sharedOn} />
        <Bool k="EBPF_SHARED_IPV6" title="IPv6" disabled={!sharedOn} />
        <Bool k="EBPF_SHARED_BYPASS_PRIVATE_ADDRESS" title="绕过私有地址" disabled={!sharedOn} />
        <Bool k="EBPF_SHARED_BYPASS_CN" title="绕过中国大陆 IP" disabled={!sharedOn} />
        <TextSetting k="EBPF_SHARED_BYPASS_RULE_SET" title="额外绕过规则集" hint="空格分隔的 rule-providers 名" mono />
        <TextSetting k="EBPF_SHARED_BYPASS_EXCLUDE" title="绕过排除" validate={cidrs} mono />
        <TextSetting k="EBPF_SHARED_INCLUDE_SOURCE_CIDR" title="只接管来源网段" validate={cidrs} mono />
        <TextSetting k="EBPF_SHARED_EXCLUDE_SOURCE_CIDR" title="排除来源网段" validate={cidrs} mono />
        <TextSetting k="EBPF_SHARED_INCLUDE_MAC_ADDRESS" title="只接管设备 MAC" validate={macs} mono />
        <TextSetting k="EBPF_SHARED_EXCLUDE_MAC_ADDRESS" title="排除设备 MAC" validate={macs} mono />
        <TextSetting k="EBPF_SHARED_BYPASS_PORT" title="绕过端口" validate={ports} mono />
        <TextSetting k="EBPF_SHARED_BYPASS_PORT_RANGE" title="绕过端口范围" validate={portRanges} mono />
      </Section>
      <Section title="数据面（本机与共享共用）" icon="settings" footer="对两条路径同时生效；修改后重新生成配置并重载核心。">
        <Bool k="EBPF_UDP_FRAGMENT" title="UDP 分片" sub="透明 UDP 套接字可把超长数据报分片发送；关闭时不分片" />
        <EnumSetting k="EBPF_FAKEIP_ICMP" title="FakeIP ICMP" options={FAKEIP_ICMP_OPTS} fallback="off" />
      </Section>
      <Section title="IPv6" icon="ipv6">
        <Bool k="IPV6_FAKE" title="虚拟 IPv6" sub="实验性：没有 IPv6 的网络上建 concord6 虚拟网卡，只给应用用；IPv6 节点需要真实 IPv6 网络" />
        <Fake6Prefer />
      </Section>
      <Fake6Status />
      <WifiPolicySection />
      <Section title="上游 DNS" icon="dns" footer="这些地址始终直连，不进 eBPF 接管。可以留空：只直连保留网段，核心自己的 DNS 查询仍按路由标记直连。">
        <TextSetting k="DNS_UPSTREAMS" title="上游 DNS 地址" hint="空格分隔的 IPv4，可留空" validate={ipv4list} mono />
      </Section>
    </Page>
  );
}

/** Wi-Fi 自动切换 (contract §12.4, NetProxy wifi-policy): only changes the actual mode, never the
 *  default mode; the switch and the list mode are independent, turning it off keeps the lists. */
function WifiPolicySection() {
  const { get } = useSettings();
  const on = get('WIFI_POLICY_ENABLED') === '1';
  const white = get('WIFI_POLICY_MODE') === 'whitelist';
  return (
    <Section
      title="Wi-Fi 自动切换"
      icon="globe"
      footer="按当前默认出口判断：黑名单命中或白名单未命中时实际模式切到直连，否则用默认模式；离开后恢复。空黑名单不绕过任何 Wi-Fi，空白名单绕过所有 Wi-Fi。名称完整匹配，区分大小写与空格。Android 10 起未开启定位时系统可能隐藏 Wi-Fi 名称。"
    >
      <Bool k="WIFI_POLICY_ENABLED" title="启用" />
      <EnumSetting k="WIFI_POLICY_MODE" title="名单模式" options={WIFI_MODE_OPTS} fallback="blacklist" />
      {white ? (
        <TextSetting k="WIFI_WHITELIST" title="白名单" hint="空格分隔；名称里有空格时用单引号括起来" validate={ssids} keepSpaces />
      ) : (
        <TextSetting k="WIFI_BLACKLIST" title="黑名单" hint="空格分隔；名称里有空格时用单引号括起来" validate={ssids} keepSpaces />
      )}
      <Bool k="WIFI_PROXY_ON_NON_WIFI" title="非 Wi-Fi 时代理" sub="移动数据或有线网络下使用默认模式；关闭则切到直连" disabled={!on} />
      <WifiPolicyState />
    </Section>
  );
}

// ---------------------------------------------------------------- fake IPv6 (IPV6_FAKE)
const FAKE6_OPTS = [
  { value: 'ipv4', label: '优先 IPv4（推荐）', sub: '假地址 fd00:c0c0::1（ULA）：双栈网站走 IPv4，只有 IPv6 的网站仍走虚拟 IPv6' },
  { value: 'ipv6', label: '优先 IPv6', sub: '假地址 2001:db8:c0c0::1：应用优先用 IPv6（旧行为）' },
];

/** FlClash's "IPv6 优先级" tile: which fake address concord6 gets. Meaningful with IPV6_FAKE=1. */
function Fake6Prefer() {
  const { get, save, s } = useSettings();
  const saving = usePending().includes('正在保存设置');
  const on = get('IPV6_FAKE') === '1';
  const v = get('FAKE6_PREFER') || 'ipv4';
  const cur = FAKE6_OPTS.find((o) => o.value === v);
  const pick = async () => {
    const n = await optionsSheet({ title: 'IPv6 优先级 / 假 IPv6 地址类型', options: FAKE6_OPTS, value: v });
    if (n && n !== v) save('FAKE6_PREFER', n);
  };
  return (
    <ListItem
      title="IPv6 优先级"
      subtitle={on ? '假 IPv6 地址类型，修改后重新应用数据面' : '打开「虚拟 IPv6」后生效'}
      value={cur ? cur.label.replace('（推荐）', '') : v}
      chevron
      disabled={!s || !on || saving}
      onClick={pick}
    />
  );
}

/** Read-only view of the fake IPv6 settings (status API fake6). Since r30 the core applies fake6
 * itself (listener local.fake6) and reports no fake6 state of its own; the kited-era view (applied
 * address, networks, counters) had nothing left writing it and is gone. */
function Fake6Status() {
  const f = useStore((s) => s.status?.fake6);
  if (!f || !f.enabled) return null;
  return (
    <Section title="虚拟 IPv6 状态" icon="activity" footer="假地址随本机 eBPF 接管交给核心（listener 的 local.fake6），改动在重新应用后生效；核心是否接管成功请看「eBPF 诊断」与核心日志。">
      <ListItem title="假地址" subtitle={f.configured || '（无有效地址）'} value={f.prefer === 'ipv6' ? '优先 IPv6' : '优先 IPv4'} />
      {/* r14 A4-10: status.fake6.projected false = gen wrote no local.fake6 (settings.rs fake6_projected) */}
      {f.projected === false && <ListItem title="未生效" subtitle="本机接管或本机 IPv6 已关闭，假 IPv6 没有交给核心" />}
    </Section>
  );
}

function DnsPage() {
  return (
    <Page title="DNS" sub>
      <Section footer="订阅里有可用的 dns 配置时使用它（和 FlClash 一样），否则使用内置 DNS。">
        <Bool k="SUB_DNS" title="使用订阅的 DNS" />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- override (core options + profile tuning)
function OverridePage() {
  const o = useOptions();
  // r14 A4-4: a settings save holds the same lock, so it blocks these too
  const pend = usePending();
  const savingOpt = pend.includes('正在保存覆写') || pend.includes('正在保存设置');
  const v6Forced = o?.IPV6_BY_EBPF === '1';
  const levels = ['silent', 'error', 'warning', 'info', 'debug'];
  const pickLevel = async () => {
    const v = await optionsSheet({ title: '日志等级', options: levels.map((l) => ({ value: l, label: l })), value: o?.LOG_LEVEL || 'info' });
    if (v && v !== o?.LOG_LEVEL) saveOptions({ LOG_LEVEL: v });
  };
  return (
    <Page title="覆写" sub>
      <Section title="常规" icon="settings">
        <ListItem title="日志等级" value={o?.LOG_LEVEL || 'info'} chevron disabled={!o || savingOpt} onClick={pickLevel} />
        {/* the backend says what the core really gets: an eBPF path with IPv6 forces it on (api.rs options) */}
        <SwitchItem
          title="IPv6"
          subtitle={v6Forced ? '核心解析和连接 IPv6 · 已由 eBPF IPv6 接管开启' : '核心解析和连接 IPv6'}
          value={v6Forced || o?.IPV6 === '1'}
          disabled={!o || savingOpt || v6Forced}
          onChange={(v) => saveOptions({ IPV6: v ? '1' : '0' })}
        />
        <SwitchItem title="域名嗅探" subtitle="从连接里识别域名（TLS / HTTP / QUIC）" value={o?.SNIFFER !== '0'} disabled={!o || savingOpt} onChange={(v) => saveOptions({ SNIFFER: v ? '1' : '0' })} />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- general
function GeneralPage() {
  return (
    <Page title="常规" sub>
      <Section title="启动" icon="power">
        <Bool k="AUTO_START" title="开机自启" sub="KernelSU / Magisk 启动后自动启动核心" />
        <Bool k="WEB_AUTO_START" title="面板后台开机自启" sub="不启动核心时也能打开面板" />
      </Section>
      <Section title="订阅" icon="profiles">
        <TextSetting k="SUB_UA" title="User-Agent" hint="下载订阅时使用" validate={(v) => (!v.trim() ? 'UA 不能为空' : /["`$\\]/.test(v) ? '含不允许的字符' : '')} />
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- update (auto updates + module upgrade)
// The core ships with the module (upstream's pinned commit + the module's patches, static, with the
// eBPF data plane) and has no update of its own since b3 (NetProxy has none): the check answers the
// module part only, and the core is updated by upgrading the module.
const CORE_WITH_MODULE = '核心随模块发布（上游固定版本 + 模块补丁，内置 eBPF 数据面），升级模块即更新核心，没有单独的核心更新。';
function partText(p?: UpdatePart): string {
  if (!p) return '';
  if (p.error) return p.error + (p.detail ? `：${p.detail}` : '');
  return p.available ? `可更新：${p.installed} → ${p.latest}` : `已是最新（${p.installed || p.latest || ''}）`;
}
// the last check / diagnosis outlives the page (it can finish while another page is open)
type Kept<T> = { value: T | null; error: string };
const keptCheck: Kept<UpdateCheck> = { value: null, error: '' };
const keptDiag: Kept<string> = { value: null, error: '' };
const keptL = new Set<() => void>();
function useKept() {
  const [, bump] = useState(0);
  useEffect(() => {
    const l = () => bump((n) => n + 1);
    keptL.add(l);
    return () => {
      keptL.delete(l);
    };
  }, []);
}
async function keep<T>(k: Kept<T>, label: string, fn: () => Promise<T>, limitMs?: number) {
  k.error = '';
  keptL.forEach((l) => l());
  const r = await runOr(label, fn, limitMs);
  if (r.ok) k.value = r.value;
  else {
    k.value = null;
    k.error = r.error;
  }
  keptL.forEach((l) => l());
}

// r14 A3-3 / A3-4: the upgrade's step while the panel follows it, and how the last one ended,
// kept across pages (as keptCheck) and read again from the backend when the page opens
const upg: { step: string; last: UpgradeJob | null } = { step: '', last: null };
const upgNotify = () => keptL.forEach((l) => l());
/** how long a finished job's result is shown when the page opens (a reload after the upgrade) */
const UPGRADE_RESULT_SECS = 15 * 60;

function UpdatePage() {
  const pending = usePending();
  useKept();
  const chk = keptCheck.value;
  const err = keptCheck.error;
  const checking = pending.includes('正在检查更新');
  const check = () => (checking ? Promise.resolve() : keep(keptCheck, '正在检查更新', () => getJson<UpdateCheck>('update', { op: 'check' }), runLimitFor('update', { op: 'check' }, false)));
  const upgrading = pending.includes('正在升级模块');
  // follow = true: a job already running (after a reload, or started in another browser)
  const follow = async (existing: boolean) => {
    upg.step = existing ? 'start' : '';
    upg.last = null;
    upgNotify();
    const r = await run(
      '正在升级模块',
      () =>
        upgradeModule(
          (st) => {
            upg.step = st;
            upgNotify();
          },
          UPGRADE_WAIT_MS,
          1500,
          existing,
        ),
      UPGRADE_WAIT_MS + 30000,
    );
    upg.step = '';
    const j = await upgradeProgress().catch(() => null);
    if (j && j.state !== 'running' && j.state !== 'idle') upg.last = j;
    upgNotify();
    if (r?.ok) toast(r.message || '完成', 'success');
    refreshStatus();
    // r14 A1-2: the install replaced the panel (run/ui): load it; the new page reads this job's
    // result again from the backend (A3-3) and shows it
    if (upgradeApplied(j?.message ?? r?.message)) setTimeout(() => location.reload(), 2500);
    else check();
  };
  const upgrade = async () => {
    if (!(await confirmDialog({ title: '升级模块', message: '下载新版模块并安装（核心随模块更新），安装后立即生效：代理会短暂停止，面板后台会重启，页面随后自动刷新。', confirmText: '升级' }))) return;
    await follow(false);
  };
  useEffect(() => {
    if (upgrading) return;
    upgradeProgress()
      .then((j) => {
        if (j.state === 'running') follow(true);
        else if ((j.state === 'ok' || j.state === 'error') && Date.now() / 1000 - (j.finished || 0) < UPGRADE_RESULT_SECS) {
          upg.last = j;
          upgNotify();
        }
      })
      .catch(() => {});
  }, []);
  const stepText = upgrading ? UPGRADE_STEPS[upg.step] || '正在升级…' : '';
  const last = !upgrading ? upg.last : null;
  // each row says its own result: a part that failed shows its reason, the other its version; when
  // the whole check failed both rows say so (the reason, from the daemon, is in the bar below)
  const sub = (p?: UpdatePart) => (checking ? '检查中…' : err ? '检查失败（原因见下方）' : partText(p) || (chk ? '没有结果' : '点「检查更新」'));
  const failed = !!err || !!chk?.module?.error;
  return (
    <Page title="更新" sub>
      <Section title="自动更新" icon="clock">
        <Bool k="SUB_AUTO_UPDATE" title="自动更新订阅" sub="按每个配置的更新间隔下载" />
      </Section>
      <Section title="版本" icon="update" footer={CORE_WITH_MODULE} trailing={<Button kind="text" onClick={check} disabled={checking}>{checking ? '检查中…' : failed ? '重试' : '检查更新'}</Button>}>
        <ListItem
          title="模块"
          subtitle={stepText || sub(chk?.module || undefined)}
          trailing={upgrading ? <Spinner size={22} /> : chk?.module?.available ? <Button onClick={upgrade}>升级</Button> : undefined}
        />
      </Section>
      {last && (
        <div class={last.state === 'error' ? 'op-error gap-top' : 'gap-top'} role={last.state === 'error' ? 'alert' : 'status'} data-testid="upgrade-last">
          <span>
            上次升级{last.state === 'ok' ? '完成' : '失败'}：{last.message || (last.state === 'ok' ? '完成' : '模块升级失败')}
          </span>
        </div>
      )}
      {err && !checking && (
        <div class="op-error gap-top" role="alert">
          <span>{err}</span>
          <button class="op-retry" onClick={check}>
            重试
          </button>
        </div>
      )}
    </Page>
  );
}

// ---------------------------------------------------------------- theme (local to this browser)
function ThemePage() {
  const theme = useStore((s) => s.theme);
  return (
    <Page title="主题" sub>
      <Section title="主题模式" icon="sun">
        {(
          [
            ['auto', '自动'],
            ['light', '浅色'],
            ['dark', '深色'],
          ] as [ThemeMode, string][]
        ).map(([v, l]) => (
          <ListItem key={v} class="no-lead" title={l} checked={theme === v} onClick={() => setTheme(v)} />
        ))}
      </Section>
    </Page>
  );
}

// ---------------------------------------------------------------- diagnostics / module logs / about
function DiagPage() {
  useKept();
  const text = keptDiag.value || '';
  const err = keptDiag.error;
  const running = usePending().includes('正在诊断');
  // r14 A3-9: an empty answer is said, never a blank page
  const runDiag = () =>
    running
      ? Promise.resolve()
      : keep(
          keptDiag,
          '正在诊断',
          async () => {
            const t = await postText('diag');
            if (!t.trim()) throw new Error('诊断没有输出');
            return t;
          },
          runLimitFor('diag'),
        );
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      toast('已复制', 'success');
    } catch {
      toast('复制失败', 'error');
    }
  };
  return (
    <Page title="诊断" sub actions={text ? [{ icon: 'copy', label: '复制', onClick: copy }] : []}>
      <Section footer="检查核心、数据面、DNS 和网络连通性（每项有时限，整份报告最多约 2 分钟），结果同时保存在 /sdcard/concord-diag.txt。">
        <ListItem icon="activity" title={running ? '正在诊断…' : err ? '重新诊断' : '运行诊断'} trailing={running ? <Spinner size={22} /> : undefined} onClick={runDiag} disabled={running} chevron={!running} />
      </Section>
      {err && !running && (
        <div class="op-error gap-top" role="alert">
          <span>诊断失败：{err}</span>
          <button class="op-retry" onClick={runDiag}>
            重试
          </button>
        </div>
      )}
      {text && !running && <pre class="pre gap-top">{text}</pre>}
    </Page>
  );
}

// ---------------------------------------------------------------- eBPF capability diagnosis
// r14 A3-6 / A3-7: the report and its error kept at module level (as keptDiag), so leaving the
// page while it runs keeps the result, and coming back while it runs waits for it instead of
// starting a second run (which the daemon refuses with 409). A new run clears the old report:
// its error or its report replaces it, as NetProxy's InboundViewModel.diagnose (manager shared
// feature/inbound/presentation/InboundViewModel.kt:252-263: one run at a time, its output, the
// error included, replaces the diagnostic).
const keptEbpf: Kept<string> = { value: null, error: '' };
const EBPF_LABEL = '正在检测 eBPF';
const probeEbpf = () => keep(keptEbpf, EBPF_LABEL, () => ebpfDiagnostics(), runLimitFor('ebpf_diag', {}, false));

function EbpfProbePage() {
  useKept();
  const text = keptEbpf.value || '';
  const err = keptEbpf.error;
  const running = usePending().includes(EBPF_LABEL);
  const probe = () => {
    if (getState().pending.includes(EBPF_LABEL)) return;
    keptEbpf.value = null;
    probeEbpf();
  };
  useEffect(() => {
    probe();
  }, []);
  return (
    <Page title="eBPF 诊断" sub actions={[{ icon: 'sync', label: '重新检测', onClick: probe }]}>
      <Section footer={EBPF_PRECHECK_NOTE}>{running && <ListItem title="正在检测…" trailing={<Spinner size={22} />} />}</Section>
      {err && !running && (
        <div class="op-error gap-top" role="alert">
          <span>eBPF 诊断失败：{err}</span>
          <button class="op-retry" onClick={probe}>
            重试
          </button>
        </div>
      )}
      {text && !running && <pre class="mono diag-text">{text}</pre>}
    </Page>
  );
}

function ModuleLogsPage() {
  const [f, setF] = useState<'service' | 'core' | 'web'>('service');
  const [text, setText] = useState<string | null>(null);
  // r14 A3-8: only the newest read may show its answer (a slow answer for the tab before, or from
  // before a refresh, is dropped), as NetProxy's LogsViewModel (manager shared
  // feature/logs/presentation/LogsViewModel.kt:28-52: a revision per read, an older revision's
  // result is discarded)
  const rev = useRef(0);
  const load = () => {
    const r = ++rev.current;
    setText(null);
    getText('logs', { f, n: 500 })
      .then((t) => r === rev.current && setText(t))
      .catch((e) => {
        if (r !== rev.current) return;
        setText('');
        toast(e.message, 'error');
      });
  };
  useEffect(load, [f]);
  useEffect(
    () => () => {
      rev.current++;
    },
    [],
  );
  return (
    <Page title="模块日志" sub actions={[{ icon: 'sync', label: '刷新', onClick: load }]}>
      <Segmented
        value={f}
        onChange={setF}
        options={[
          { value: 'service', label: '模块' },
          { value: 'core', label: '核心' },
          { value: 'web', label: '面板' },
        ]}
      />
      <div class="gap-top">{text === null ? <div class="loading-full"><Spinner size={32} /></div> : text ? <pre class="pre">{text}</pre> : <Empty icon="logs" title="暂无日志" />}</div>
    </Page>
  );
}

function AboutPage() {
  const st = useStore((s) => s.status);
  const running = useRunning();
  const { s, get } = useSettings();
  const pending = usePending();
  const coreOp = async (op: 'restart') => {
    const r = await run('正在重启核心', () => post('core', { op }), runLimitFor('core', { op }));
    if (r?.ok) toast('核心已重启', 'success');
    refreshStatus();
  };
  const apply = async () => {
    const r = await run('正在应用配置', () => post('apply'), runLimitFor('apply'));
    if (r?.ok) toast(r.apply?.message || (applyFailed(r.apply) ? '应用失败' : '已应用'), applyFailed(r.apply) ? 'error' : 'success');
    refreshStatus();
  };
  return (
    <Page title="关于" sub>
      <Section>
        <ListItem title="Concord TProxy" subtitle={st?.version || ''} />
        <ListItem title="核心" value={running ? `运行中 · pid ${st?.pid}` : '未运行'} />
        <ListItem title="核心守护" value={st?.watchdog?.startsWith('running') ? '运行中' : '已停止'} />
        {/* r14 A3-11: the updater thread runs for either job (updater.rs ACTIVE: SUB_AUTO_UPDATE=1
            or a bypass-mainland switch on), so one "自动更新：运行中" row read as the subscription
            switch not working: each job says its own state, the thread's "stopped" stays */}
        <ListItem
          title="订阅自动更新"
          value={!st?.updater?.startsWith('running') ? '已停止' : !s ? '' : get('SUB_AUTO_UPDATE').replace(/"/g, '') === '1' ? '已开启' : '已关闭'}
        />
        <ListItem
          title="国内网段每日刷新"
          value={
            !st?.updater?.startsWith('running')
              ? '已停止'
              : !s
                ? ''
                : ['EBPF_LOCAL_BYPASS_CN', 'EBPF_SHARED_BYPASS_CN'].some((k) => get(k).replace(/"/g, '') === '1')
                  ? '已开启'
                  : '已关闭（未开启绕过中国大陆 IP）'
          }
        />
      </Section>
      <Section title="操作" icon="terminal">
        <ListItem icon="restart" title={pending.includes('正在重启核心') ? '正在重启核心…' : '重启核心'} disabled={!running || pending.some((p) => ['正在启动', '正在停止', '正在重启核心'].includes(p))} onClick={() => coreOp('restart')} />
        <ListItem icon="sync" title={pending.includes('正在应用配置') ? '正在应用配置…' : '重新生成并应用配置'} disabled={pending.includes('正在应用配置')} onClick={apply} />
      </Section>
      <Section title="固定参数" icon="lock" footer="这些值只能在 settings.ini 里修改。">
        {s ? Object.entries(s.readonly).map(([k, v]) => <ListItem key={k} class="no-lead" title={k} value={v} />) : <ListItem title="加载中…" />}
      </Section>
    </Page>
  );
}

export function ToolPage(props: { page: string; arg: string }) {
  switch (props.page) {
    case 'requests':
      return <Requests />;
    case 'rules':
      return <RulesView />;
    case 'resources':
      return <Resources />;
    case 'logs':
      return <Logs />;
    case 'network':
      return <NetworkPage />;
    case 'dns':
      return <DnsPage />;
    case 'access':
      return <Access />;
    case 'override':
      return <OverridePage />;
    case 'general':
      return <GeneralPage />;
    case 'update':
      return <UpdatePage />;
    case 'theme':
      return <ThemePage />;
    case 'diag':
      return <DiagPage />;
    case 'ebpf':
      return <EbpfProbePage />;
    case 'modlogs':
      return <ModuleLogsPage />;
    case 'about':
      return <AboutPage />;
    case 'providers':
      return <Providers />;
  }
  back();
  return null;
}
