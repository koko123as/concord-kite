// The core's Clash-compatible external controller (127.0.0.1:CONTROLLER_PORT, secret = the panel
// password). Port comes from the module API's status.controllerPort.
import { getToken } from './api';
import { getState } from './store';

export const TEST_URL = 'https://www.gstatic.com/generate_204';
export const TEST_TIMEOUT = 5000;

function port(): number {
  return getState().status?.controllerPort || 9090;
}
export function base(): string {
  return `http://127.0.0.1:${port()}`;
}

export class CoreError extends Error {
  status: number;
  constructor(m: string, s: number) {
    super(m);
    this.status = s;
  }
}

/** how long a controller request may take: a group's delay test runs its nodes in parallel, each
 * up to TEST_TIMEOUT; everything else answers at once */
function limitFor(path: string): number {
  return /\/delay\?|\/healthcheck$/.test(path) ? TEST_TIMEOUT + 25000 : /^\/providers\/.*$/.test(path) ? 60000 : 15000;
}

export async function req<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  let r: Response;
  const ms = limitFor(path);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), ms);
  try {
    r = await fetch(base() + path, {
      method,
      headers: {
        Authorization: `Bearer ${getToken()}`,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: 'no-store',
      signal: ac.signal,
    });
  } catch {
    clearTimeout(timer);
    if (ac.signal.aborted) throw new CoreError(`核心 ${Math.round(ms / 1000)} 秒没有回应（${method} ${path.split('?')[0]}）`, 0);
    throw new CoreError(`无法连接核心控制接口 ${base()}（核心没有运行或正在重启？）`, 0);
  }
  clearTimeout(timer);
  if (!r.ok) {
    let m = `核心返回 HTTP ${r.status}`;
    try {
      const j = await r.json();
      if (j?.message) m = `${String(j.message)}（HTTP ${r.status}）`;
    } catch {
      /* empty */
    }
    throw new CoreError(m, r.status);
  }
  if (r.status === 204) return undefined as T;
  const t = await r.text();
  return (t ? JSON.parse(t) : undefined) as T;
}

const enc = encodeURIComponent;

// ---------------------------------------------------------------- shapes
export interface DelayHistory {
  time: string;
  delay: number;
}
export interface Proxy {
  name: string;
  type: string;
  now?: string;
  all?: string[];
  history?: DelayHistory[];
  udp?: boolean;
  hidden?: boolean;
  icon?: string;
  testUrl?: string;
}
export interface Conn {
  id: string;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload: string;
  metadata: {
    network: string;
    type: string;
    sourceIP: string;
    sourcePort: string;
    destinationIP: string;
    destinationPort: string;
    host: string;
    process?: string;
    processPath?: string;
    sniffHost?: string;
    uid?: number;
  };
}
export interface ConnSnapshot {
  downloadTotal: number;
  uploadTotal: number;
  connections: Conn[] | null;
  memory?: number;
}
export interface Rule {
  type: string;
  payload: string;
  proxy: string;
  size?: number;
}
export interface ProxyProvider {
  name: string;
  type: string;
  vehicleType: string;
  proxies: Proxy[];
  updatedAt?: string;
  subscriptionInfo?: { Upload: number; Download: number; Total: number; Expire: number };
}
export interface RuleProvider {
  name: string;
  behavior: string;
  format?: string;
  ruleCount: number;
  type: string;
  updatedAt: string;
  vehicleType: string;
}

// ---------------------------------------------------------------- calls
export const getProxies = () => req<{ proxies: Record<string, Proxy> }>('GET', '/proxies');
export const selectProxy = (group: string, name: string) => req('PUT', `/proxies/${enc(group)}`, { name });
export const proxyDelay = (name: string, url = TEST_URL) =>
  req<{ delay: number }>('GET', `/proxies/${enc(name)}/delay?url=${enc(url)}&timeout=${TEST_TIMEOUT}`);
export const groupDelay = (group: string, url = TEST_URL) =>
  req<Record<string, number>>('GET', `/group/${enc(group)}/delay?url=${enc(url)}&timeout=${TEST_TIMEOUT}`);
export const getConfigs = () => req<{ mode: string; 'log-level'?: string }>('GET', '/configs');
export const setMode = (mode: string) => req('PATCH', '/configs', { mode });
/** The core's eBPF data plane (`GET /ebpf`, core patch 0001/0002); `config` is the ebpf: section
 *  the core applied for its current mode (strict CN direct: `direct-cn` false in global mode). */
export interface EbpfState {
  running?: boolean;
  config?: { 'direct-cn'?: boolean };
}
export const getEbpf = () => req<EbpfState>('GET', '/ebpf');
export const getConnections = () => req<ConnSnapshot>('GET', '/connections');
export const closeConnection = (id: string) => req('DELETE', `/connections/${enc(id)}`);
export const closeAllConnections = () => req('DELETE', '/connections');
export const getRules = () => req<{ rules: Rule[] }>('GET', '/rules');
export const getVersion = () => req<{ version: string; meta?: boolean }>('GET', '/version');
export const getProxyProviders = () => req<{ providers: Record<string, ProxyProvider> }>('GET', '/providers/proxies');
export const updateProxyProvider = (n: string) => req('PUT', `/providers/proxies/${enc(n)}`);
export const healthcheckProvider = (n: string) => req('GET', `/providers/proxies/${enc(n)}/healthcheck`);
export const getRuleProviders = () => req<{ providers: Record<string, RuleProvider> }>('GET', '/providers/rules');
export const updateRuleProvider = (n: string) => req('PUT', `/providers/rules/${enc(n)}`);

/** A websocket stream (traffic / memory / logs / connections) that reconnects while open. */
export function stream<T>(path: string, onData: (d: T) => void, onState?: (up: boolean) => void): () => void {
  let ws: WebSocket | null = null;
  let closed = false;
  let timer = 0;
  let wait = 1000;
  const open = () => {
    if (closed) return;
    const sep = path.includes('?') ? '&' : '?';
    try {
      ws = new WebSocket(`ws://127.0.0.1:${port()}${path}${sep}token=${enc(getToken())}`);
    } catch {
      timer = window.setTimeout(open, wait);
      return;
    }
    ws.onopen = () => {
      wait = 1000;
      onState?.(true);
    };
    ws.onmessage = (e) => {
      try {
        onData(JSON.parse(e.data as string) as T);
      } catch {
        /* ignore a bad frame */
      }
    };
    ws.onclose = () => {
      onState?.(false);
      if (closed) return;
      timer = window.setTimeout(open, wait);
      wait = Math.min(wait * 2, 10000);
    };
    ws.onerror = () => ws?.close();
  };
  open();
  return () => {
    closed = true;
    clearTimeout(timer);
    if (ws) {
      const w = ws;
      w.onclose = null;
      w.onmessage = null;
      w.onerror = null;
      // closing a socket that is still connecting logs a browser error; close it once open
      if (w.readyState === WebSocket.CONNECTING) w.onopen = () => w.close();
      else w.close();
    }
  };
}

export function lastDelay(p?: Proxy): number | undefined {
  const h = p?.history;
  if (!h || !h.length) return undefined;
  return h[h.length - 1].delay;
}

export const GROUP_TYPES = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay', 'Smart']);
