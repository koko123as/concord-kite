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
  /** the answer's `content` (a=ebpf_diag's report text on ebpf.status_invalid / ebpf.unsupported), '' when none */
  content: string;
  constructor(message: string, status: number, detail = '', content = '') {
    super(detail && detail !== message ? `${message}：${detail}` : message);
    this.status = status;
    this.detail = detail;
    this.short = message;
    this.content = content;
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
    case 'ebpf_diag':
      return s(15);
    case 'mode':
      return s(120 + 15);
    case 'update':
      // op=module only starts the background job (202 at once, N-1); its end is read with
      // op=progress (upgradeModule below, UPGRADE_WAIT_MS)
      return q.op === 'module' ? s(20) : s(30);
    case 'profile_add':
      return s(180 + 90);
    case 'profile_update':
      return q.id ? s(180 + 90) : s(300 + 90);
    case 'kitecn_update':
      return s(180);
    case 'core':
      return q.op === 'stop' ? s(45) : s(120 + 15);
    case 'settings':
      return post ? s(120 + 90) : 20000;
    case 'groupicon':
      return s(20);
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
    let content = '';
    try {
      const j = await r.json();
      if (j && typeof j.error === 'string' && j.error.trim()) msg = j.error.trim();
      if (j && typeof j.detail === 'string') detail = j.detail.trim();
      if (j && typeof j.content === 'string') content = j.content;
    } catch {
      /* not json */
    }
    throw new ApiError(msg, r.status, detail, content);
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

/** The module upgrade's background job (GET a=update&op=progress; run/upgrade.json). */
export interface UpgradeJob {
  state: 'idle' | 'running' | 'ok' | 'error';
  step?: string;
  message?: string;
}

/**
 * How long the panel follows an upgrade job at most (API-7): the backend's worst case, the
 * downloads' shared limit (CONCORDD_LIMIT_DOWNLOAD 180 s), the wait for the state lock the
 * install runs under (120 s, step `lock`), the installer's (CONCORDD_LIMIT_INSTALL 300 s), the
 * core's restart after a failed or timed-out install (B1, step `restore`, CONCORDD_LIMIT_START
 * 120 s) and a margin. The job ends by those limits itself.
 */
export const UPGRADE_WAIT_MS = (180 + 120 + 300 + 120 + 60) * 1000;

/**
 * Upgrade the module (N-1): POST starts the backend's job, then its progress is read until it
 * ends. The install restarts the panel backend, so a failed read in between (no connection for a
 * moment) is waited out; the result survives the restart in run/upgrade.json.
 */
export async function upgradeModule(onStep?: (step: string) => void, waitMs = UPGRADE_WAIT_MS, everyMs = 1500): Promise<OkResult> {
  let j = await post<UpgradeJob>('update', { op: 'module' });
  const end = Date.now() + waitMs;
  while (j.state === 'running') {
    if (j.step) onStep?.(j.step);
    if (Date.now() > end) throw new ApiError(`模块升级 ${Math.round(waitMs / 1000)} 秒内没有结束，请稍后在「检查更新」查看结果`, 0);
    await new Promise((r) => setTimeout(r, everyMs));
    try {
      j = await getJson<UpgradeJob>('update', { op: 'progress' });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) throw e;
      // the backend restarting (concordd install's web restart): read again
    }
  }
  if (j.state === 'ok') return { ok: true, message: j.message };
  throw new ApiError(j.message || '模块升级失败', 500);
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
  controllerPort: number;
  current: string;
  currentName: string;
  /** mtime of the generated profile the core runs (changes on apply / reload) */
  configAt?: number;
  mode: string;
  lastError: string;
  /** schema 6 EBPF_LOCAL_DNS_MODE / EBPF_SHARED_DNS_MODE as saved (hijack / respect_policy / off;
   * was dnsHijack, DNS_HIJACK); the profile projects off while the actual mode is direct */
  dnsMode?: { local: string; shared: string };
  watchdog: string;
  updater: string;
  /** fake IPv6 (IPV6_FAKE) state; added in r8-fix31, absent from older modules */
  fake6?: Fake6Status;
  /** Wi-Fi policy (schema 6 WIFI_POLICY_*): what concordd's last pass saw and did; absent until
   * concordd reports it (the panel then shows no mode source) */
  wifiPolicy?: WifiPolicyStatus | null;
  /** schema 6 EBPF_LOCAL_DATA_PLANE / EBPF_LOCAL_ENABLED and, on cgroup, what the running core
   * reported for its socket hooks (`active`, `off`, `failed: why`; "" when not known); absent from
   * older modules */
  localPlane?: LocalPlaneStatus;
}
/** status.localPlane (schema 6). concordd sends EBPF_LOCAL_DATA_PLANE as saved, which the 5→6
 *  migration already wrote (tc → socket_assign); the panel ships with its concordd, so no `tc`. */
export interface LocalPlaneStatus {
  /** EBPF_LOCAL_DATA_PLANE */
  setting: 'socket_assign' | 'cgroup' | string;
  /** EBPF_LOCAL_ENABLED; absent = enabled (schema 6 default 1) */
  enabled?: boolean;
}
/** status.wifiPolicy: every field optional, the panel shows only what is there. */
export interface WifiPolicyStatus {
  /** WIFI_POLICY_ENABLED */
  enabled?: boolean;
  /** WIFI_POLICY_MODE */
  mode?: 'blacklist' | 'whitelist' | string;
  /** the default uplink is a Wi-Fi */
  wifi?: boolean;
  /** '' when not on Wi-Fi or the name could not be read */
  ssid?: string;
  /** the actual mode is direct because of the policy */
  active?: boolean;
  /** the mode put back when the policy stops applying (the default mode) */
  defaultMode?: string;
  /** why the name could not be read (Android 10+ hides it without location) */
  note?: string;
}
export interface Fake6Status {
  enabled: boolean;
  prefer: 'ipv4' | 'ipv6';
  /** the address the settings ask for (projected to the listener's local.fake6) */
  configured: string;
  /** whether the generated profile carries local.fake6 (IPV6_FAKE=1 and the local path on) */
  projected?: boolean;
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
  /** what the core really gets ('1' / '0'): IPV6, or forced on by an eBPF path with IPv6 (api.rs options) */
  IPV6_EFFECTIVE?: string;
  /** '1' when an enabled eBPF path with IPv6 turns the core's IPv6 on whatever IPV6 says */
  IPV6_BY_EBPF?: string;
}
export interface Settings {
  editable: Record<string, string>;
  readonly: Record<string, string>;
}
export interface AppEntry {
  p: string;
  u: number;
  s: number;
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
  /** the whole check failed (timeout, no answer) */
  error?: string;
  detail?: string;
}

/** An apply answer that did not leave the new profile in force. concordd's `service apply` answers
 *  OK | SAVED | REJECTED | ERROR (service.rs apply); only OK (hot reload taken) and SAVED (core not
 *  running, used at the next start) succeeded. REJECTED (the core took the profile but not its
 *  listeners, the old one went back) is a failure, as NetProxy treats any apply error
 *  (host/config.go:325-326 → rollbackConfigApply). BUG-2: it used to count as success. */
export function applyFailed(a?: ApplyInfo): boolean {
  return !!a && !/^(OK|SAVED)$/.test(a.state);
}

// ---------------------------------------------------------------- concordd (contract §11 / §12.3)
/** Shown with every eBPF diagnosis: `concord tools ebpf status` is a pre-check (contract §11). */
export const EBPF_PRECHECK_NOTE = '预检通过不等于已接管：这里只检查内核能力与配置，实际接管以核心启动日志与请求记录为准。';

/** a=ebpf_diag: concordd runs `concord tools ebpf status --json` and answers `{ok, text}` with the
 *  readable report (raw=1 would give the JSON under `report`; api.rs ebpf_diag). A failed check
 *  (422 ebpf.unsupported / ebpf.status_invalid) still carries the report text as `content`: shown
 *  like a passed one, as NetProxy's manager does (InboundViewModel.kt:256-260, content when not
 *  blank, else the error). */
export const ebpfDiagnostics = async () => {
  try {
    return (await getJson<{ text?: string }>('ebpf_diag')).text || '';
  } catch (e) {
    if (e instanceof ApiError && e.content.trim()) return e.content;
    throw e;
  }
};

/** Switch the outbound mode through concordd (contract §12.3): concordd holds the state lock,
 *  regenerates and reloads when the effective inbound DNS changes (direct ⇒ dns-mode off),
 *  otherwise PATCHes the core and reads GET /configs back. The panel no longer PATCHes /configs. */
export const setCoreMode = (mode: string) => post('mode', { mode });
