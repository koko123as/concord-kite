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
  /** r13 ⑤: the answer's JSON object as sent (an undone settings / options apply carries
   *  `restored`, `runtime` and `apply` beside its error), null when it was not JSON */
  body: Record<string, unknown> | null;
  constructor(message: string, status: number, detail = '', content = '', body: Record<string, unknown> | null = null) {
    super(detail && detail !== message ? `${message}：${detail}` : message);
    this.status = status;
    this.detail = detail;
    this.short = message;
    this.content = content;
    this.body = body;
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
/** util.rs Limit::Apply (APPLY_WORST_SECS: generation + two PUTs + a stop) */
export const APPLY_LIMIT_SECS = 150;
/** util.rs Limit::Recover (APPLY_RECOVER_SECS, NetProxy config_transaction.go:339 rollback budget
 *  2×30 s + 2×10 s + 10 s): the runtime recovery after a settings / options apply that failed */
export const RECOVER_LIMIT_SECS = 90;
/** api.rs LOCK_WAIT: how long a request waits for the state lock before its 409 */
export const LOCK_WAIT_SECS = 20;
/** util.rs Limit::Download (one subscription / kite-cn download) */
export const DOWNLOAD_LIMIT_SECS = 180;
/** util.rs Limit::UpdateAll (`profile update-all`) */
export const UPDATE_ALL_LIMIT_SECS = 300;
/** util.rs Limit::Start (`service start` / `restart`) */
export const START_LIMIT_SECS = 120;
/** util.rs Limit::Stop (`service stop`) */
export const STOP_LIMIT_SECS = 45;
/** util.rs Limit::Quick (`service status` after a core op) */
export const QUICK_LIMIT_SECS = 15;
/** what the panel waits on top of the daemon's worst case */
export const WAIT_MARGIN_SECS = 30;
/** r13 ②: what a busy marker (store.ts run / runOr) waits on top of its request's own time
 *  limit, so the request's abort (raw below) always comes first and says what timed out */
export const RUN_MARGIN_SECS = 10;
/** r13 ②: a read after the action inside the same busy marker (settings.ts reads the saved values
 *  back): a GET's time limit (timeoutFor, not a POST) */
export const READ_LIMIT_SECS = 20;
/** r13 ⑫: a=appicon's own limit, about 45 s: up to two `pm` runs of api.rs apk_path (`list
 *  packages -f`, then `path`; util.rs Limit::Quick each) and 15 s for the APK read */
export const APPICON_LIMIT_SECS = 2 * QUICK_LIMIT_SECS + 15;

/** B2 (r12): the daemon's worst case per action, from its own limits (api.rs mode / profile_add /
 *  profile_update / kitecn_update: the state lock, then the download, then `service apply` —
 *  kitecn.rs update_now runs its reload under Limit::Apply too). api.rs
 *  panel_waits_at_least_the_daemons_worst_case checks these against the Rust constants. */
export const BACKEND_WORST_SECS = {
  mode: LOCK_WAIT_SECS + APPLY_LIMIT_SECS,
  // r13 #1 / #3: the download runs before the state lock is taken now; a change of the current
  // profile whose apply fails is put back (the transaction's recovery, RECOVER)
  profile_add: LOCK_WAIT_SECS + DOWNLOAD_LIMIT_SECS + APPLY_LIMIT_SECS + RECOVER_LIMIT_SECS,
  profile_update: LOCK_WAIT_SECS + DOWNLOAD_LIMIT_SECS + APPLY_LIMIT_SECS + RECOVER_LIMIT_SECS,
  profile_update_all: LOCK_WAIT_SECS + UPDATE_ALL_LIMIT_SECS + APPLY_LIMIT_SECS + RECOVER_LIMIT_SECS,
  kitecn_update: LOCK_WAIT_SECS + DOWNLOAD_LIMIT_SECS + APPLY_LIMIT_SECS,
  // A1 (r12): a script saved with a remote address on the current profile: the script's download
  // (profile.rs put-script, Limit::Download), the apply, the transaction's recovery
  script_url: LOCK_WAIT_SECS + DOWNLOAD_LIMIT_SECS + APPLY_LIMIT_SECS + RECOVER_LIMIT_SECS,
  // the candidate check (APPLY), the apply, the recovery (R1-3)
  settings: LOCK_WAIT_SECS + 2 * APPLY_LIMIT_SECS + RECOVER_LIMIT_SECS,
  // a profile edit of the current profile (yaml / rules / script without url) and the other POSTs
  profile_edit: LOCK_WAIT_SECS + APPLY_LIMIT_SECS + RECOVER_LIMIT_SECS,
  // A3 (r12): core op=stop / start / restart, then `service status` when the core is gone
  core_stop: LOCK_WAIT_SECS + STOP_LIMIT_SECS + QUICK_LIMIT_SECS,
  core_start: LOCK_WAIT_SECS + START_LIMIT_SECS + QUICK_LIMIT_SECS,
} as const;

export function timeoutFor(a: string, q: Query = {}, post = false): number {
  const s = (sec: number) => (sec + WAIT_MARGIN_SECS) * 1000;
  switch (a) {
    case 'diag':
      // the daemon's Limit::Diag: its probes' caps (86 s, service.rs DIAG_PROBES_WORST_SECS) + 34 s
      return s(120);
    case 'ebpf_diag':
      return s(15);
    case 'mode':
      return s(BACKEND_WORST_SECS.mode);
    case 'update':
      // op=module only starts the background job (202 at once, N-1); its end is read with
      // op=progress (upgradeModule below, UPGRADE_WAIT_MS)
      return q.op === 'module' ? s(20) : s(30);
    case 'profile_add':
      return s(BACKEND_WORST_SECS.profile_add);
    case 'profile_update':
      return q.id ? s(BACKEND_WORST_SECS.profile_update) : s(BACKEND_WORST_SECS.profile_update_all);
    case 'kitecn_update':
      return s(BACKEND_WORST_SECS.kitecn_update);
    case 'core':
      return q.op === 'stop' ? s(BACKEND_WORST_SECS.core_stop) : s(BACKEND_WORST_SECS.core_start);
    case 'settings':
    case 'options':
      // R1-3 (r12): the candidate check (APPLY), the apply, and the recovery when it failed
      return post ? s(BACKEND_WORST_SECS.settings) : 20000;
    case 'script':
      // A1 (r12): with a remote address the script is downloaded first
      if (post && q.url) return s(BACKEND_WORST_SECS.script_url);
      return post ? s(BACKEND_WORST_SECS.profile_edit) : 20000;
    case 'groupicon':
      return s(20);
    case 'appicon':
      // r13 ⑫: up to two `pm` runs (Limit::Quick each) and the APK read (api.rs appicon /
      // apk_path), about 45 s in all; the default 20 s gave up before the daemon did
      return APPICON_LIMIT_SECS * 1000;
    default:
      // profile_set / select / delete / yaml / rules / script / apply / revisions (a profile edit
      // of the current profile is a transaction too: its recovery after the apply)
      return post ? s(BACKEND_WORST_SECS.profile_edit) : 20000;
  }
}

/**
 * r13 ②: how long a busy marker (store.ts run / runOr) may last for this action: its request's own
 * limit (timeoutFor, the daemon's worst case plus WAIT_MARGIN_SECS), `reads` GETs after it in the
 * same marker, and RUN_MARGIN_SECS, so the request is always aborted (and says so) before the
 * marker's guard fires. Was a fixed 360 s, shorter than settings (440 s), profile_update_all
 * (500 s) and script_url (470 s).
 */
export function runLimitFor(a: string, q: Query = {}, post = true, reads = 0): number {
  return timeoutFor(a, q, post) + (reads * READ_LIMIT_SECS + RUN_MARGIN_SECS) * 1000;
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
    let body: Record<string, unknown> | null = null;
    try {
      const j = await r.json();
      if (j && typeof j === 'object' && !Array.isArray(j)) body = j;
      if (j && typeof j.error === 'string' && j.error.trim()) msg = j.error.trim();
      if (j && typeof j.detail === 'string') detail = j.detail.trim();
      if (j && typeof j.content === 'string') content = j.content;
    } catch {
      /* not json */
    }
    throw new ApiError(msg, r.status, detail, content, body);
  }
  return r;
}

/** An image the API serves (app / proxy-group icon) as a blob, with the token header an <img>
 * cannot send; null when there is none. Never hangs (time limit as for any request). `status` is
 * the HTTP status (0: no answer, timed out), `retryAfter` the seconds of a Retry-After header
 * (concordd answers "busy" as 404 + Retry-After, api.rs icon_busy; 0 when absent). */
export async function getImage(
  a: string,
  q: Query,
): Promise<{ blob: Blob | null; label: string; status: number; retryAfter: number }> {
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
    const ra = Number(r.headers.get('retry-after') || '');
    const retryAfter = Number.isFinite(ra) && ra > 0 ? ra : 0;
    const ok = r.ok && (r.headers.get('content-type') || '').startsWith('image/');
    return { blob: ok ? await r.blob() : null, label, status: r.status, retryAfter };
  } catch {
    return { blob: null, label: '', status: 0, retryAfter: 0 };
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
  /** when it ended (seconds since the epoch), 0 while it runs */
  finished?: number;
}

/**
 * How long the panel follows an upgrade job at most (API-7): the backend's worst case, the
 * downloads' shared limit (CONCORDD_LIMIT_DOWNLOAD 180 s), the wait for the state lock the
 * install runs under (120 s, step `lock`), the installer's (CONCORDD_LIMIT_INSTALL 300 s), the
 * core's restart after a failed or timed-out install (B1, step `restore`, CONCORDD_LIMIT_START
 * 120 s) and a margin. The job ends by those limits itself.
 */
export const UPGRADE_WAIT_MS = (180 + 120 + 300 + 120 + 60) * 1000;

/** r14 A3-4: the job's step (update.rs module_steps) in words */
export const UPGRADE_STEPS: Record<string, string> = {
  start: '正在开始升级…',
  check: '正在检查新版本…',
  download: '正在下载…',
  verify: '正在校验…',
  lock: '正在等待其他操作结束…',
  install: '正在安装…',
  restore: '正在恢复核心…',
};

/** r14 A1-2: the job's message when the new version was installed (update.rs applied_message),
 *  also when it ended as an error because the core or the backend was not as before */
export const upgradeApplied = (m?: string) => !!m && m.startsWith('已安装 ');

/** the upgrade job's state now (r14 A3-3: read when the page opens, a reload or another browser) */
export const upgradeProgress = () => getJson<UpgradeJob>('update', { op: 'progress' });

/**
 * Upgrade the module (N-1): POST starts the backend's job, then its progress is read until it
 * ends. The install restarts the panel backend, so a failed read in between (no connection for a
 * moment) is waited out; the result survives the restart in run/upgrade.json. r14 A3-3: a job
 * already running (409, started before a reload or from another browser) is followed instead, as
 * is one when `follow` says so (no POST).
 */
export async function upgradeModule(onStep?: (step: string) => void, waitMs = UPGRADE_WAIT_MS, everyMs = 1500, follow = false): Promise<OkResult> {
  let j: UpgradeJob;
  if (follow) j = { state: 'running' };
  else {
    try {
      j = await post<UpgradeJob>('update', { op: 'module' });
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e;
      j = { state: 'running' };
    }
  }
  const end = Date.now() + waitMs;
  while (j.state === 'running') {
    if (j.step) onStep?.(j.step);
    if (Date.now() > end) throw new ApiError(`模块升级 ${Math.round(waitMs / 1000)} 秒内没有结束，请稍后回到本页查看结果`, 0);
    await new Promise((r) => setTimeout(r, everyMs));
    try {
      j = await upgradeProgress();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) throw e;
      // the backend restarting (concordd install's web restart): read again
    }
  }
  if (j.state === 'ok') return { ok: true, message: j.message };
  throw new ApiError(j.message || '模块升级失败', 500);
}

/** A1-8: the page was opened from somewhere that is not the module's panel port */
export const NOT_PANEL_TEXT = `这里不是模块面板的地址（${typeof location === 'undefined' ? '' : location.host}，可能是核心自带的 external-ui），请打开 http://127.0.0.1:9091/（settings.ini 的 WEB_PORT），或在 root 终端运行 concordd service panel`;

/**
 * Checks a password without touching the stored one: true when it is right, false when the
 * module answers 401 (the password is wrong). A1-9: any other failure is not a wrong password and
 * is thrown with what the module said (403 Host / Origin, 503 busy, 500), as NetProxy tells
 * api.unauthorized apart from the rest (manager HostAccessViewModel.kt:85 UNAUTHORIZED only for
 * that code, UiText.kt maps the others to their own words).
 */
export async function tryToken(t: string): Promise<boolean> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 20000);
  let r: Response;
  try {
    r = await fetch('/cgi-bin/api?a=status', { headers: { 'X-Token': t }, cache: 'no-store', signal: ac.signal });
  } catch {
    throw new ApiError(`无法连接模块后台（${location.host}）`, 0);
  } finally {
    clearTimeout(timer);
  }
  if (r.ok) return true;
  let error = '';
  try {
    const j = await r.json();
    if (j && typeof j.error === 'string') error = j.error.trim();
  } catch {
    /* not json */
  }
  // A1-8: every concordd failure carries `error` (api.rs fail); an answer without it comes from
  // something else on this port, e.g. the core's controller serving this same page as its
  // external-ui (127.0.0.1:9090/ui/, gen.rs external-ui), which does not take X-Token
  if (!error && (r.status === 401 || r.status === 404)) throw new ApiError(NOT_PANEL_TEXT, r.status);
  if (r.status === 401) return false;
  // concordd api.rs gate: `bad host` / `bad origin` (NetProxy httpapi/server.go:249, 299:
  // 此网页不能访问管理接口 / 管理接口 Host 无效)
  if (r.status === 403) throw new ApiError(`此地址不能访问模块面板（${location.host}），请用 http://127.0.0.1:端口/ 或 http://localhost:端口/ 打开`, 403, error);
  if (r.status === 503) throw new ApiError(error || '模块后台忙，请稍后重试', 503);
  throw new ApiError(error || `请求失败（HTTP ${r.status}）`, r.status);
}

// ---------------------------------------------------------------- shapes (api.rs)
export interface ApplyInfo {
  state: string;
  message: string;
}
/** N-5: how the core is after an apply that did not keep the change (api.rs Undo.runtime) */
export type RuntimeState = 'unchanged' | 'restored' | 'failed' | 'unknown';
export interface OkResult {
  ok: boolean;
  message?: string;
  status?: string;
  apply?: ApplyInfo;
  id?: string;
  changed?: string;
  /** N-5: the files were put back (api.rs Undo; only when the apply did not keep the change) */
  restored?: boolean;
  /** r13 ⑨ (kitecn_update): a reload was run for the list: true it took, false it failed; absent
   *  when none was run (unchanged list, or the core busy: then `pending`) */
  reloaded?: boolean;
  /** r13 ⑨ (kitecn_update): the list's reload is still owed (done later by the updater) */
  pending?: boolean;
  /** N-5: the core's runtime after the put-back, apart from the files */
  runtime?: RuntimeState;
  runtime_error?: string;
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
/** r13 #6 / #11: a subscription / override-script address as concordd accepts it (profile.rs
 *  check_url): http:// or https:// in lower case, then no whitespace, control character, quote,
 *  backtick, dollar or backslash. The URL fields check with this, so a link the daemon refuses is
 *  refused in the form already. */
export const URL_RE = /^https?:\/\/[^\s\x00-\x1f\x7f-\x9f"`$\\]+$/;

/** r13 #10: an update interval as concordd accepts it (profile.rs parse_interval): digits only,
 *  0 to 8760 */
export function intervalOk(v: string): boolean {
  return /^\d+$/.test(v) && Number(v) <= 8760;
}

export function applyFailed(a?: ApplyInfo): boolean {
  return !!a && !/^(OK|SAVED)$/.test(a.state);
}

const RUNTIME_ZH: Record<RuntimeState, string> = {
  unchanged: '未受影响',
  restored: '已按原设置恢复',
  failed: '恢复失败',
  unknown: '状态未知',
};

/** N-5: an apply that did not keep the change answers the files (`restored`) and the core's
 *  runtime (`runtime`, `runtime_error`) apart (api.rs Txn::finish, NetProxy config_transaction.go
 *  :361-400: 磁盘恢复 and 旧 runtime 恢复 each reported on its own). Shown as two parts, the files
 *  first; '' for an answer without them (the change was kept). */
export function undoSummary(r?: Pick<OkResult, 'restored' | 'runtime' | 'runtime_error'> | null): string {
  if (!r || r.restored === undefined) return '';
  const files = `设置文件：${r.restored ? '已还原' : '未能还原'}`;
  if (!r.runtime) return files;
  const rt = RUNTIME_ZH[r.runtime] || r.runtime;
  const err = r.runtime_error && r.runtime !== 'unchanged' && r.runtime !== 'restored' ? `：${r.runtime_error}` : '';
  return `${files} · 核心运行：${rt}${err}`;
}

/** r13 ⑤: an apply answer that did not keep the change: the files were put back (`restored`, the
 *  daemon answers it as an error since r13) or the apply itself failed (applyFailed) */
export function applyUndone(r?: Pick<OkResult, 'restored' | 'apply'> | null): boolean {
  return !!r && (r.restored !== undefined || applyFailed(r.apply));
}

/** r13 ⑤: POST an apply action (settings / options) and hand back an undone apply's answer
 *  (`ok:false`, `restored`, `runtime`, `apply`) as a result rather than an error, so its toast can
 *  show the files and the runtime apart (undoSummary); every other error is thrown as before */
export async function postApply(a: string, body: string): Promise<OkResult> {
  try {
    return await post(a, {}, body);
  } catch (e) {
    if (e instanceof ApiError && e.body && e.body.restored !== undefined) return { ...(e.body as unknown as OkResult), ok: false };
    throw e;
  }
}

/** r13 ⑨: the toast of a kitecn_update answer (api.rs kitecn_answer): a reload that failed
 *  (`reloaded:false`: the list is saved, the core still runs the old one) is an error; a reload
 *  still owed (`pending:true`: the core was busy, the updater does it) is plain information; else
 *  a success (also an older daemon's answer without the fields). */
export function kitecnToastLevel(r: Pick<OkResult, 'reloaded' | 'pending'>): 'success' | 'info' | 'error' {
  if (r.reloaded === false) return 'error';
  return r.pending ? 'info' : 'success';
}

/** The toast of a settings / options / profile-edit answer: the apply's message, and for an apply
 *  that was undone the files and the runtime apart (N-5) */
export function applyResultText(r: OkResult, fallback = ''): string {
  const undo = undoSummary(r);
  const main = r.apply?.message || r.message || fallback;
  return undo ? `${main}（${undo}）` : main;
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
export const setCoreMode = (mode: string) => post<ModeAnswer>('mode', { mode });

/** a=mode (api.rs mode): the saved default mode, the mode the core is brought to (the Wi-Fi policy
 *  keeps it direct on a network it bypasses: mode.rs actual_for) and, for GET, the core's own
 *  (GET /configs; '' while the core is stopped). As NetProxy service.ModeState (mode /
 *  runtime_mode). */
export interface ModeAnswer extends OkResult {
  defaultMode?: string;
  actualMode?: string;
  coreMode?: string;
}
