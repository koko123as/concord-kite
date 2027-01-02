// Shared data: module status polling and the core's live streams (shared, ref-counted).
import { useEffect, useState } from 'preact/hooks';
import { getJson, type ModeAnswer, type Profile, type Status } from './api';
import { getState, setState, useStore } from './store';
import { stream, type ConnSnapshot, getConfigs, getProxies, type Proxy } from './clash';

export async function refreshStatus(): Promise<Status | null> {
  try {
    const s = await getJson<Status>('status');
    setState({ status: s, statusError: '', auth: 'ok' });
    return s;
  } catch (e) {
    if (getState().auth !== 'login') setState({ statusError: e instanceof Error ? e.message : String(e) });
    return null;
  }
}

let pollTimer = 0;
export function startStatusPoll() {
  clearInterval(pollTimer);
  pollTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible' && getState().auth === 'ok') refreshStatus();
  }, 4000);
}

export function useRunning(): boolean {
  return useStore((s) => !!s.status?.running);
}

/**
 * Which core instance and profile the panel is looking at: changes when the core starts, restarts
 * (new pid) or another profile is selected. Everything read from the core's controller (groups,
 * selected nodes, mode, exit address) is read again when it changes.
 */
export function coreKey(s = getState().status): string {
  return s?.running ? `${s.pid || 0}:${s.current || ''}:${s.configAt || 0}` : '';
}
export function useCoreKey(): string {
  return useStore((s) => coreKey(s.status));
}

// ---------------------------------------------------------------- live core streams
export interface Live {
  up: number;
  down: number;
  upHist: number[];
  downHist: number[];
  upTotal: number;
  downTotal: number;
  memory: number;
  conns: number;
  upPeak: number;
  downPeak: number;
}
const HIST = 30;
const zero = (): Live => ({ up: 0, down: 0, upHist: Array(HIST).fill(0), downHist: Array(HIST).fill(0), upTotal: 0, downTotal: 0, memory: 0, conns: 0, upPeak: 0, downPeak: 0 });
let live: Live = zero();
const liveL = new Set<() => void>();
let liveRefs = 0;
let liveStop: (() => void) | null = null;

function emit(p: Partial<Live>) {
  live = { ...live, ...p };
  liveL.forEach((l) => l());
}

function liveStart() {
  const a = stream<{ up: number; down: number; upTotal?: number; downTotal?: number }>('/traffic', (d) => {
    const upHist = [...live.upHist.slice(1), d.up || 0];
    const downHist = [...live.downHist.slice(1), d.down || 0];
    emit({
      up: d.up || 0,
      down: d.down || 0,
      upHist,
      downHist,
      upPeak: Math.max(live.upPeak, d.up || 0),
      downPeak: Math.max(live.downPeak, d.down || 0),
      ...(d.upTotal !== undefined ? { upTotal: d.upTotal } : {}),
      ...(d.downTotal !== undefined ? { downTotal: d.downTotal } : {}),
    });
  });
  const b = stream<{ inuse: number }>('/memory', (d) => emit({ memory: d.inuse || 0 }));
  const c = stream<ConnSnapshot>('/connections?interval=2000', (d) =>
    emit({ conns: d.connections?.length || 0, upTotal: d.uploadTotal || live.upTotal, downTotal: d.downloadTotal || live.downTotal }),
  );
  liveStop = () => {
    a();
    b();
    c();
  };
}

/** Live traffic / memory while mounted and the core runs. */
export function useLive(): Live {
  const running = useRunning();
  const [v, setV] = useState(live);
  useEffect(() => {
    if (!running) return;
    const l = () => setV(live);
    liveL.add(l);
    if (liveRefs++ === 0) liveStart();
    return () => {
      liveL.delete(l);
      if (--liveRefs === 0) {
        liveStop?.();
        liveStop = null;
        live = zero();
      }
    };
  }, [running]);
  return running ? v : zero();
}

// ---------------------------------------------------------------- proxies (shared by dashboard / proxies page)
let proxies: Record<string, Proxy> = {};
let proxiesLoaded = false;
let proxiesError = '';
let proxiesKey = '';
const proxL = new Set<() => void>();

export async function refreshProxies(): Promise<void> {
  const key = coreKey();
  if (!key) {
    proxies = {};
    proxiesLoaded = false;
    proxiesError = '';
    proxiesKey = '';
    proxL.forEach((l) => l());
    return;
  }
  try {
    const p = (await getProxies()).proxies || {};
    // an answer from a core that has since been replaced is not this one's
    if (coreKey() !== key) return;
    proxies = p;
    proxiesLoaded = true;
    proxiesError = '';
    proxiesKey = key;
  } catch (e) {
    // keep what the same core said last; say why there is nothing new
    if (proxiesKey !== key) proxies = {};
    proxiesLoaded = proxiesKey === key;
    proxiesError = `读取策略组失败：${e instanceof Error ? e.message : String(e)}`;
  }
  proxL.forEach((l) => l());
}

export function patchProxy(name: string, p: Partial<Proxy>) {
  if (!proxies[name]) return;
  proxies = { ...proxies, [name]: { ...proxies[name], ...p } };
  proxL.forEach((l) => l());
}

export function useProxies(): { proxies: Record<string, Proxy>; loaded: boolean; error: string } {
  const key = useCoreKey();
  const [, setN] = useState(0);
  useEffect(() => {
    const l = () => setN((n) => n + 1);
    proxL.add(l);
    refreshProxies();
    return () => {
      proxL.delete(l);
    };
  }, [key]);
  return { proxies, loaded: proxiesLoaded, error: proxiesError };
}

// ---------------------------------------------------------------- outbound mode (shared: dashboard / proxies page)
let coreMode = '';
let coreModeError = '';
const modeL = new Set<() => void>();
export async function refreshMode(): Promise<void> {
  const key = coreKey();
  if (!key) {
    // A1-7: no core, so no mode of its own: the saved default mode is the one the next start
    // takes (GET a=mode defaultMode), as NetProxy service/control.go:153-156 shows
    // ConfiguredOutboundMode while stopped
    coreModeError = '';
    try {
      const v = await getJson<ModeAnswer>('mode');
      if (coreKey()) return;
      coreMode = String(v?.defaultMode || '').toLowerCase();
    } catch {
      coreMode = '';
    }
  } else {
    try {
      const c = await getConfigs();
      if (coreKey() !== key) return;
      coreMode = String(c?.mode || 'rule').toLowerCase();
      coreModeError = '';
    } catch (e) {
      coreModeError = `读取出站模式失败：${e instanceof Error ? e.message : String(e)}`;
    }
  }
  modeL.forEach((l) => l());
}
export function setCoreModeLocal(m: string) {
  coreMode = m;
  coreModeError = '';
  modeL.forEach((l) => l());
}
export function useMode(): { mode: string; error: string } {
  const key = useCoreKey();
  const [, setN] = useState(0);
  useEffect(() => {
    const l = () => setN((n) => n + 1);
    modeL.add(l);
    refreshMode();
    return () => {
      modeL.delete(l);
    };
  }, [key]);
  return { mode: coreMode, error: coreModeError };
}

/** Groups in the order of GLOBAL's list (as Clash dashboards show them), GLOBAL itself last. */
export function orderedGroups(all: Record<string, Proxy>, includeGlobal = false): Proxy[] {
  const isGroup = (p?: Proxy) => !!p && Array.isArray(p.all);
  const g = all.GLOBAL;
  const names = (g?.all || []).filter((n) => isGroup(all[n]) && !all[n].hidden);
  const rest = Object.keys(all).filter((n) => n !== 'GLOBAL' && isGroup(all[n]) && !all[n].hidden && !names.includes(n));
  const list = [...names, ...rest].map((n) => all[n]);
  if (includeGlobal && g) list.push(g);
  return list;
}

// ---------------------------------------------------------------- profiles
let profiles: Profile[] = [];
let profilesLoaded = false;
const profL = new Set<() => void>();

let profilesError = '';
export async function refreshProfiles(): Promise<void> {
  try {
    profiles = await getJson<Profile[]>('profiles');
    profilesLoaded = true;
    profilesError = '';
  } catch (e) {
    profilesError = `读取配置列表失败：${e instanceof Error ? e.message : String(e)}`;
  }
  profL.forEach((l) => l());
}
export function profilesErr(): string {
  return profilesError;
}

export function useProfiles(): { profiles: Profile[]; loaded: boolean } {
  const [, setN] = useState(0);
  useEffect(() => {
    const l = () => setN((n) => n + 1);
    profL.add(l);
    refreshProfiles();
    return () => {
      profL.delete(l);
    };
  }, []);
  return { profiles, loaded: profilesLoaded };
}
