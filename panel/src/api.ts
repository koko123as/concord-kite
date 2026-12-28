// Module API of concordd: GET/POST /cgi-bin/api?a=ACTION (native/concordd/src/api.rs).
// Auth: X-Token header = the panel password (also the core's controller secret).
import { setState } from './store';

const TOKEN_KEY = 'concord/token';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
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

async function raw(a: string, q: Query = {}, body?: string, token = getToken()): Promise<Response> {
  const post = body !== undefined;
  let r: Response;
  try {
    r = await fetch(`/cgi-bin/api?${qs({ a, ...q })}`, {
      method: post ? 'POST' : 'GET',
      headers: { 'X-Token': token, ...(post ? { 'Content-Type': 'text/plain;charset=utf-8' } : {}) },
      body: post ? body : undefined,
      cache: 'no-store',
    });
  } catch {
    throw new ApiError(`无法连接模块后台（${location.host}）`, 0);
  }
  if (r.status === 401) {
    setState({ auth: 'login' });
    throw new ApiError('需要密码（token）', 401);
  }
  if (!r.ok) {
    let msg = `请求失败（HTTP ${r.status}）`;
    try {
      const j = await r.json();
      if (j && typeof j.error === 'string' && j.error.trim()) msg = j.error.trim();
    } catch {
      /* not json */
    }
    throw new ApiError(msg, r.status);
  }
  return r;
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
  try {
    const r = await fetch('/cgi-bin/api?a=status', { headers: { 'X-Token': t }, cache: 'no-store' });
    return r.ok;
  } catch {
    throw new ApiError(`无法连接模块后台（${location.host}）`, 0);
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
  mode: string;
  lastError: string;
  dnsHijack: string;
  watchdog: string;
  updater: string;
  /** fake IPv6 (IPV6_FAKE) state; added in r8-fix31, absent from older modules */
  fake6?: Fake6Status;
}
export interface Fake6Status {
  enabled: boolean;
  prefer: 'ipv4' | 'ipv6';
  /** the address the settings ask for */
  configured: string;
  /** the address kited applied ('' while not running / not active) */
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
/** upgrade.sh check: each part is {installed, latest, available} or {error, detail} */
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
}

/** A human line for an apply result ("SAVED ..." / "OK ..." / "ERROR ..."). */
export function applyText(a?: ApplyInfo): string {
  if (!a) return '';
  return a.message || a.state;
}
export function applyFailed(a?: ApplyInfo): boolean {
  return !!a && /^(ERROR|FAIL)/.test(a.state);
}
