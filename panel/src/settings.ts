// settings.ini keys the panel may change (scripts/settings.def "edit" flag) and the core options
// file (override/options), through the module API.
import { useEffect, useState } from 'preact/hooks';
import { applyFailed, applyResultText, getJson, post, undoSummary, type OkResult, type Options, type Settings } from './api';
import { refreshStatus } from './data';
import { run, toast } from './store';

let cache: Settings | null = null;
const listeners = new Set<() => void>();

export async function loadSettings(): Promise<Settings | null> {
  try {
    cache = await getJson<Settings>('settings');
    listeners.forEach((l) => l());
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), 'error');
  }
  return cache;
}

function resultText(r: OkResult): string {
  // N-5: an undone apply shows the files and the core's runtime apart (api.ts undoSummary)
  const parts = [r.message, r.apply && r.apply.message, undoSummary(r)].filter(Boolean);
  return parts.join('；');
}

/** POST KEY=VALUE lines; refreshes the cache and status, shows what the module did. */
export async function saveSettings(patch: Record<string, string>): Promise<boolean> {
  const lines = Object.entries(patch).map(([k, v]) => `${k}=${v}`);
  if (!lines.length) return true;
  // the busy marker stays until the saved values are read back, so a switch never shows the old
  // value after its action ended
  const r = await run('正在保存设置', async () => {
    try {
      return await post('settings', {}, lines.join('\n') + '\n');
    } finally {
      await loadSettings();
    }
  });
  refreshStatus();
  if (!r?.ok) return false;
  const msg = resultText(r);
  const failed = /失败/.test(msg) || applyFailed(r.apply);
  toast(msg || (r.changed ? '已保存' : '没有变化'), failed ? 'error' : 'success');
  return true;
}

export function useSettings(): { s: Settings | null; get: (k: string) => string; save: (k: string, v: string) => Promise<boolean> } {
  const [, setN] = useState(0);
  useEffect(() => {
    const l = () => setN((n) => n + 1);
    listeners.add(l);
    loadSettings();
    return () => {
      listeners.delete(l);
    };
  }, []);
  return {
    s: cache,
    get: (k) => cache?.editable[k] ?? cache?.readonly[k] ?? '',
    save: (k, v) => saveSettings({ [k]: v }),
  };
}

// ---------------------------------------------------------------- core options (override/options)
// LOG_LEVEL / IPV6 / SNIFFER; SUB_DNS is saved through settings (the same settings.ini key)
let opts: Options | null = null;
const optL = new Set<() => void>();

export async function loadOptions() {
  try {
    opts = await getJson<Options>('options');
    optL.forEach((l) => l());
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), 'error');
  }
}

export async function saveOptions(patch: Partial<Options>): Promise<boolean> {
  const cur = { LOG_LEVEL: 'info', IPV6: '0', SNIFFER: '1', ...(opts || {}), ...patch } as Options;
  const body = [`LOG_LEVEL=${cur.LOG_LEVEL || 'info'}`, `IPV6=${cur.IPV6 === '1' ? 1 : 0}`, `SNIFFER=${cur.SNIFFER === '0' ? 0 : 1}`].join('\n') + '\n';
  const r = await run('正在保存覆写', async () => {
    try {
      return await post('options', {}, body);
    } finally {
      await loadOptions();
    }
  });
  if (!r?.ok) return false;
  const failed = applyFailed(r.apply);
  toast(applyResultText(r, '已保存'), failed ? 'error' : 'success');
  return true;
}

export function useOptions(): Options | null {
  const [, setN] = useState(0);
  useEffect(() => {
    const l = () => setN((n) => n + 1);
    optL.add(l);
    loadOptions();
    return () => {
      optL.delete(l);
    };
  }, []);
  return opts;
}
