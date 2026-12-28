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
  busy: string; // a running module action ("" when idle)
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
  busy: '',
};

const listeners = new Set<() => void>();

export function getState(): AppState {
  return state;
}

export function setState(patch: Partial<AppState>) {
  state = { ...state, ...patch };
  // a running module action, also for the end-to-end test (tests/panel/e2e.py waits on it)
  if ('busy' in patch) document.documentElement.dataset.busy = state.busy;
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

/** Runs a module action with a busy marker; errors become an error banner. */
export async function run<T>(label: string, fn: () => Promise<T>): Promise<T | undefined> {
  setState({ busy: label });
  try {
    return await fn();
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), 'error');
    return undefined;
  } finally {
    setState({ busy: '' });
  }
}
