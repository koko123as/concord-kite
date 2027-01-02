// A tiny global store (no library): state object + listeners + a hook.
import { useEffect, useState } from 'preact/hooks';
import type { Status } from './api';

export type ThemeMode = 'auto' | 'light' | 'dark';

export interface Banner {
  id: number;
  text: string;
  level: 'info' | 'success' | 'error';
}

export interface AppState {
  auth: 'checking' | 'login' | 'ok';
  status: Status | null;
  statusError: string;
  banners: Banner[];
  theme: ThemeMode;
  /** module actions still running (their labels); each button looks only at its own */
  pending: string[];
  /** the newest running module action ("" when idle), kept for the progress texts */
  busy: string;
}

const THEME_KEY = 'concord/theme';

function initialTheme(): ThemeMode {
  try {
    const t = localStorage.getItem(THEME_KEY);
    if (t === 'light' || t === 'dark') return t;
  } catch {
    /* ignore */
  }
  return 'auto';
}

let state: AppState = {
  auth: 'checking',
  status: null,
  statusError: '',
  banners: [],
  theme: initialTheme(),
  pending: [],
  busy: '',
};

const listeners = new Set<() => void>();

export function getState(): AppState {
  return state;
}

export function setState(patch: Partial<AppState>) {
  state = { ...state, ...patch };
  // running module actions, also for the end-to-end test (tests/panel/e2e.py waits on it)
  if ('pending' in patch) document.documentElement.dataset.busy = state.pending.join('|');
  listeners.forEach((l) => l());
}

export function useStore<T>(sel: (s: AppState) => T): T {
  const [v, setV] = useState(() => sel(state));
  useEffect(() => {
    const l = () => setV(() => sel(state));
    listeners.add(l);
    l();
    return () => {
      listeners.delete(l);
    };
  }, []);
  return v;
}

let bannerId = 0;
export function toast(text: string, level: Banner['level'] = 'info') {
  if (!text) return;
  const b = { id: ++bannerId, text, level };
  setState({ banners: [b] }); // one at a time, like FlClash's banner
  setTimeout(() => setState({ banners: state.banners.filter((x) => x.id !== b.id) }), level === 'error' ? 6000 : 3500);
}

export function setTheme(t: ThemeMode) {
  try {
    if (t === 'auto') localStorage.removeItem(THEME_KEY);
    else localStorage.setItem(THEME_KEY, t);
  } catch {
    /* ignore */
  }
  setState({ theme: t });
}

/** The labels of the running actions (re-renders when they change). */
export function usePending(): string[] {
  return useStore((s) => s.pending);
}

function track(label: string, on: boolean) {
  const p = [...state.pending];
  if (on) p.push(label);
  else {
    const i = p.indexOf(label);
    if (i >= 0) p.splice(i, 1);
  }
  setState({ pending: p, busy: p[p.length - 1] || '' });
}

/** r13 ②: the default guard of run() / runOr() when the caller passes no `limitMs`: the longest
 *  request any action makes (api.ts timeoutFor: BACKEND_WORST_SECS + WAIT_MARGIN_SECS), one read
 *  after it (READ_LIMIT_SECS) and RUN_MARGIN_SECS. A literal (api.ts imports this module, so no
 *  value is imported back from it); api.rs panel_waits_at_least_the_daemons_worst_case checks it
 *  against every BACKEND_WORST_SECS. Was 6 min, shorter than settings / update-all / script_url; 620 s since the
 *  profile transactions (r13 #1) add RECOVER to update-all: 560 + 30 + 20 + 10. */
export const RUN_LIMIT_SECS = 620;
/** Longest a module action may keep its button busy, whatever happens to its request. */
export const RUN_LIMIT_MS = RUN_LIMIT_SECS * 1000;

/**
 * Runs a module action with a busy marker for its own button; errors become an error banner.
 * The marker always goes away: when the action ends, fails, or runs past `limitMs` (the request
 * itself is aborted by api.ts before that). A caller passes api.ts runLimitFor(action) for the
 * action it runs (r13 ②), so the guard follows the daemon's own worst case for it.
 */
export async function run<T>(label: string, fn: () => Promise<T>, limitMs = RUN_LIMIT_MS): Promise<T | undefined> {
  track(label, true);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const guard = new Promise<never>((_, rej) => {
      timer = setTimeout(() => rej(new Error(`${label.replace(/^正在/, '')}没有在 ${Math.round(limitMs / 1000)} 秒内完成，请重试`)), limitMs);
    });
    return await Promise.race([fn(), guard]);
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), 'error');
    return undefined;
  } finally {
    if (timer) clearTimeout(timer);
    track(label, false);
  }
}

/** Like run(), but hands the error back instead of a banner (pages that show it inline). */
export async function runOr<T>(label: string, fn: () => Promise<T>, limitMs = RUN_LIMIT_MS): Promise<{ ok: true; value: T } | { ok: false; error: string }> {
  track(label, true);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const guard = new Promise<never>((_, rej) => {
      timer = setTimeout(() => rej(new Error(`${label.replace(/^正在/, '')}没有在 ${Math.round(limitMs / 1000)} 秒内完成`)), limitMs);
    });
    return { ok: true, value: await Promise.race([fn(), guard]) };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  } finally {
    if (timer) clearTimeout(timer);
    track(label, false);
  }
}
