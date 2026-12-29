// Module API of concordd: GET/POST /cgi-bin/api?a=ACTION (native/concordd/src/api.rs).
// Auth: X-Token header = the panel password (also the core's controller secret).
import { setState } from './store';

const TOKEN_KEY = 'concord/token';

export class ApiError extends Error {
  status: number;
  /** the daemon's underlying reason (script stderr, curl's message, exit code), when it gave one */
  detail: string;
  /** the daemon's short message without the detail */
  short: string;
  constructor(message: string, status: number, detail = '') {
    super(detail && detail !== message ? `${message}：${detail}` : message);
    this.status = status;
    this.detail = detail;
    this.short = message;
  }
}

export function getToken(): string {
  try {
    return localStorage.getItem(TOKEN_KEY) || '';
  } catch {
    return '';
  }
}

export function setToken(t: string) {
  try {
    if (t) localStorage.setItem(TOKEN_KEY, t);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* private mode */
  }
}

type Query = Record<string, string | number | undefined>;

function qs(q: Query): string {
  return Object.entries(q)
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
    .join('&');
}

/**
 * How long the panel waits for an answer, per action: the daemon's own time limit for the
 * script behind it (native/concordd/src/util.rs Limit) plus its 20 s wait for the state lock and
 * a margin. Reads answer at once.
 */
export function timeoutFor(a: string, q: Query = {}, post = false): number {
  const s = (sec: number) => (sec + 30) * 1000;
  switch (a) {
    case 'diag':
      return s(60);
    case 'ebpf_probe':
    case 'ebpf_diag':
      return s(15);
    case 'mode':
      return s(120 + 15);
    case 'update':
      return q.op === 'module' || q.op === 'core' ? s(180) : s(30);
    case 'profile_add':
      return s(180 + 90);
    case 'profile_update':
      return q.id ? s(180 + 90) : s(300 + 90);
    case 'geo_update':
      return s(180);
    case 'core':
      return q.op === 'stop' ? s(45) : s(120 + 15);
    case 'settings':
      return post ? s(120 + 90) : 20000;
    case 'groupicon':
      return s(20);
    case 'appicon':
      return 30000;
    case 'exitip':
      return 25000;
    default:
      // profile_set / select / delete / yaml / rules / script / options / apply / revisions
      return post ? s(60 + 90) : 20000;
  }
}

async function raw(a: string, q: Query = {}, body?: string, token = getToken()): Promise<Response> {
  const post = body !== undefined;
  const ms = timeoutFor(a, q, post);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), ms);
  let r: Response;
  try {
    r = await fetch(`/cgi-bin/api?${qs({ a, ...q })}`, {
      method: post ? 'POST' : 'GET',
      headers: { 'X-Token': token, ...(post ? { 'Content-Type': 'text/plain;charset=utf-8' } : {}) },
      body: post ? body : undefined,
      cache: 'no-store',
      signal: ac.signal,
    });
  } catch {
    clearTimeout(timer);
    if (ac.signal.aborted) throw new ApiError(`模块后台 ${Math.round(ms / 1000)} 秒没有回应，已放弃这次请求`, 0);
    throw new ApiError(`无法连接模块后台（${location.host}）`, 0);
  }
  clearTimeout(timer);
  if (r.status === 401) {
    setState({ auth: 'login' });
    throw new ApiError('需要密码（token）', 401);
  }
  if (!r.ok) {
    let msg = `请求失败（HTTP ${r.status}）`;
    let detail = '';
    try {
      const j = await r.json();
      if (j && typeof j.error === 'string' && j.error.trim()) msg = j.error.trim();
      if (j && typeof j.detail === 'string') detail = j.detail.trim();
    } catch {
      /* not json */
    }
    throw new ApiError(msg, r.status, detail);
  }
  return r;
}

/** An image the API serves (app / proxy-group icon) as a blob, with the token header an <img>
 * cannot send; null when there is none. Never hangs (time limit as for any request). */
export async function getImage(a: string, q: Query): Promise<{ blob: Blob | null; label: string }> {
  const ms = timeoutFor(a, q);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), ms);
  try {
    const r = await fetch(`/cgi-bin/api?${qs({ a, ...q })}`, { headers: { 'X-Token': getToken() }, signal: ac.signal });
    let label = '';
    try {
      label = decodeURIComponent(r.headers.get('x-app-label') || '');
    } catch {
      /* not encoded */
    }
    const ok = r.ok && (r.headers.get('content-type') || '').startsWith('image/');
    return { blob: ok ? await r.blob() : null, label };
  } catch {
    return { blob: null, label: '' };
  } finally {
    clearTimeout(timer);
  }
}

export async function getJson<T>(a: string, q: Query = {}): Promise<T> {
  return (await raw(a, q)).json() as Promise<T>;
}
export async function getText(a: string, q: Query = {}): Promise<string> {
  return (await raw(a, q)).text();
}
export async function post<T = OkResult>(a: string, q: Query = {}, body = ''): Promise<T> {
  return (await raw(a, q, body)).json() as Promise<T>;
}
export async function postText(a: string, q: Query = {}, body = ''): Promise<string> {
  return (await raw(a, q, body)).text();
}

/** Checks a password without touching the stored one. */
export async function tryToken(t: string): Promise<boolean> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 20000);
  try {
    const r = await fetch('/cgi-bin/api?a=status', { headers: { 'X-Token': t }, cache: 'no-store', signal: ac.signal });
    return r.ok;
  } catch {
    throw new ApiError(`无法连接模块后台（${location.host}）`, 0);
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------- shapes (api.rs)
export interface ApplyInfo {
  state: string;
  message: string;
}
export interface OkResult {
  ok: boolean;
  message?: string;
  status?: string;
  apply?: ApplyInfo;
  id?: string;
  changed?: string;
}
export interface Status {
  running: boolean;
  pid: number;
  version: string;
  dataplane: string;
  dataplaneActive: string;
  ebpfIgnored: string;
  controllerPort: number;
  current: string;
  currentName: string;
  /** mtime of the generated profile the core runs (changes on apply / reload) */
  configAt?: number;
  mode: string;
  lastError: string;
  dnsHijack: string;
  watchdog: string;
  updater: string;
  /** fake IPv6 (IPV6_FAKE) state; added in r8-fix31, absent from older modules */
  fake6?: Fake6Status;
  /** eBPF CN direct (EBPF_DIRECT_CN) as the last profile generation decided; null before the
   * first generation, absent from older modules */
  cnDirect?: CnDirectStatus | null;
  /** Wi-Fi auto direct (WIFI_DIRECT_SSIDS): the list and what the daemon's last pass saw and did;
   * absent from older modules */
  wifiDirect?: WifiDirectStatus;
  /** EBPF_LOCAL_PLANE and, on cgroup, what the running core reported for its socket hooks
   * (`active`, `off`, `failed: why`; "" when not known); absent from older modules */
  localPlane?: LocalPlaneStatus;
}
export interface LocalPlaneStatus {
  setting: 'tc' | 'cgroup' | string;
  state: string;
}
export interface WifiDirectStatus {
  /** WIFI_DIRECT_SSIDS is not empty */
  enabled: boolean;
  ssids: string[];
  /** the default network is a Wi-Fi */
  wifi: boolean;
  iface: string;
  /** '' when not on Wi-Fi or the name could not be read */
  ssid: string;
  /** nl80211 / cmd / dumpsys */
  ssidSource: string;
  matched: boolean;
  /** the core is in direct because of this */
  active: boolean;
  /** someone chose another mode on this Wi-Fi: left alone until it is left */
  manual: boolean;
  /** 'auto' | 'user' | '' */
  modeBy: string;
  /** the mode put back on leaving */
  prevMode: string;
  /** why the name could not be read (Android 10+ hides it without location) */
  note: string;
  error: string;
  checkedAt: number;
  last: string;
  lastAt: number;
}
/** One line of the eBPF capability diagnosis (a=ebpf_probe, concordd ebpfprobe.rs). */
export interface EbpfProbeItem {
  key: string;
  title: string;
  ok: boolean;
  required: boolean;
  detail: string;
  /** what to do; empty when ok */
  advice: string;
}

/** a=ebpf_probe: `concordd ebpf probe --json` (also run/ebpf.probe.json). */
export interface EbpfProbe {
  tc: boolean;
  lpm_v4: boolean;
  lpm_v6: boolean;
  cgroup_sock: boolean;
  btf: boolean;
  kernel: string;
  ok: boolean;
  /** every missing required capability or conflict, in Chinese */
  reasons: string[];
  conclusion: string;
  warnings: string[];
  plane: string;
  items: EbpfProbeItem[];
}

export interface CnDirectStatus {
  /** settings.ini EBPF_DIRECT_CN at that generation was not 0 */
  enabled: boolean;
  /** EBPF_DIRECT_CN at that generation: 0 off / 1 strict / 2 loose; absent from older modules */
  mode?: 'off' | 'strict' | 'loose';
  /** the core's ebpf: section got direct-cn: true (strict: the rule-order gate passed; loose: always) */
  active: boolean;
  /** GEOIP,CN,DIRECT comes before every rule that could route a CN address elsewhere */
  gateOk: boolean;
  /** why the gate is closed ('' when open), names the rule */
  reason: string;
  /** 1-based position of that rule (0 = not one rule) */
  index: number;
  rule: string;
  /** loose mode: rules (and a non-rule profile mode) that no longer apply to CN addresses */
  warnings?: string[];
  /** process rules before GEOIP,CN,DIRECT handed to the core by app uid (cnx.rs); absent when none */
  uidRules?: { index: number; rule: string }[];
  /** how many uids are excluded from the CN direct networks for them */
  excludeUids?: number;
}
export interface Fake6Status {
  enabled: boolean;
  prefer: 'ipv4' | 'ipv6';
  /** the address the settings ask for */
  configured: string;
  /** the address the core's data plane applied ('' while not running / not active) */
  address: string;
  /** supervisor's feature line: active | inactive: ... | failed: ... ('' = no event yet) */
  state: string;
  /** kernel can create the dummy link (probe); null = not probed */
  dummyLink: boolean | null;
  tables: number[];
  /** "TABLE (iface,...)" per table carrying the fake default route */
  nets: string[];
  fake6Drop: number | null;
  redirected6: number | null;
}
export interface UserInfo {
  upload: number;
  download: number;
  total: number;
  expire: number;
}
export interface Profile {
  id: string;
  name: string;
  type: string; // url | file
  mode: string; // full | nodes
  updated: number;
  interval: number;
  current: boolean;
  hasConfig: boolean;
  rules: number;
  script: string; // none | local | remote
  userinfo: UserInfo | null;
}
export interface Options {
  LOG_LEVEL: string;
  IPV6: string;
  SNIFFER: string;
  SUB_DNS: string;
}
export interface Settings {
  editable: Record<string, string>;
  readonly: Record<string, string>;
}
export interface AppEntry {
  p: string;
  u: number;
  s: number;
  /** the app's label, once its icon was read from the APK */
  n?: string;
  /** other Android users (work profile, app clones) that have the app */
  us?: number[];
}
export interface Revision {
  ts: number;
  how: string;
  profile: string;
  size: number;
  current: boolean;
}
export interface Resource {
  name: string;
  size: number;
  mtime: number;
}
/** concordd update check: each part is {installed, latest, available} or {error, detail} */
export interface UpdatePart {
  installed?: string;
  latest?: string;
  available?: boolean;
  error?: string;
  detail?: string;
}
export interface UpdateCheck {
  module?: UpdatePart;
  core?: UpdatePart;
  /** the whole check failed (timeout, no answer) */
  error?: string;
  detail?: string;
}

/** A human line for an apply result ("SAVED ..." / "OK ..." / "ERROR ..."). */
export function applyText(a?: ApplyInfo): string {
  if (!a) return '';
  return a.message || a.state;
}
export function applyFailed(a?: ApplyInfo): boolean {
  return !!a && /^(ERROR|FAIL)/.test(a.state);
}

/** a=exitip: the core's exit address, looked up through the core (concordd exitip.rs) */
export interface ExitIp {
  ok: boolean;
  /** false when the core was not running at the time of the request */
  running?: boolean;
  error?: string;
  ip: string;
  country?: string;
  countryCode?: string;
  city?: string;
  org?: string;
  source?: string;
  via?: string;
}

// ---------------------------------------------------------------- concordd (contract §11 / §12.3)
/** Shown with every eBPF diagnosis: `concord tools ebpf status` is a pre-check (contract §11). */
export const EBPF_PRECHECK_NOTE = '预检通过不等于已接管：这里只检查内核能力与配置，实际接管以核心启动日志与请求记录为准。';

/** a=ebpf_diag: concordd runs `concord tools ebpf status --json` and answers readable text
 *  (raw=1 would give the JSON). Backend endpoint required on concordd (contract §11, Q4). */
export const ebpfDiagnostics = () => getText('ebpf_diag');

/** Switch the outbound mode through concordd (contract §12.3): concordd holds the state lock,
 *  regenerates and reloads when the effective inbound DNS changes (direct ⇒ dns-mode off),
 *  otherwise PATCHes the core and reads GET /configs back. The panel no longer PATCHes /configs. */
export const setCoreMode = (mode: string) => post('mode', { mode });
