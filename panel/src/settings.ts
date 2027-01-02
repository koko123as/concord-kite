// settings.ini keys the panel may change (scripts/settings.def "edit" flag) and the core options
// file (override/options), through the module API.
import { useEffect, useState } from 'preact/hooks';
import { applyResultText, applyUndone, getJson, postApply, runLimitFor, undoSummary, type OkResult, type Options, type Settings } from './api';
import { refreshStatus } from './data';
import { run, toast } from './store';

let cache: Settings | null = null;
const listeners = new Set<() => void>();

/** r13 ⑤: the settings as last read from the daemon (what is saved), for a page that resets its
 *  edits to them after a save */
export function savedSettings(): Settings | null {
  return cache;
}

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

/** POST KEY=VALUE lines; refreshes the cache and status, shows what the module did. True only
 *  when the write stays: r13 ⑤, an apply that was undone (the daemon's error answer with
 *  `restored`, api.rs undone_answer) or that failed is false, so the page keeps it as not saved. */
export async function saveSettings(patch: Record<string, string>): Promise<boolean> {
  const lines = Object.entries(patch).map(([k, v]) => `${k}=${v}`);
  if (!lines.length) return true;
  // the busy marker stays until the saved values are read back, so a switch never shows the old
  // value after its action ended (r13 ②: its guard is the POST's limit and the read's)
  const r = await run(
    '正在保存设置',
    async () => {
      try {
        return await postApply('settings', lines.join('\n') + '\n');
      } finally {
        await loadSettings();
      }
    },
    runLimitFor('settings', {}, true, 1),
  );
  refreshStatus();
  if (!r) return false;
  const msg = resultText(r);
  const undone = !r.ok || applyUndone(r);
  const failed = undone || /失败/.test(msg);
  toast(msg || (undone ? '保存失败' : r.changed ? '已保存' : '没有变化'), failed ? 'error' : 'success');
  return !undone;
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
/** r13 ⑧: the last read of override/options succeeded (a save sends every value, so it is only
 *  made from values read from the daemon) */
let optsRead = false;
const optL = new Set<() => void>();

export async function loadOptions() {
  try {
    opts = await getJson<Options>('options');
    optsRead = true;
    optL.forEach((l) => l());
  } catch (e) {
    optsRead = false;
    toast(e instanceof Error ? e.message : String(e), 'error');
  }
}

/** r13 ⑧: the body of an options save: every value as read, the patch over it. LOG_LEVEL goes back
 *  as it is, empty included (empty = the profile's own log-level, gen.rs build; it used to be
 *  written as info). Null without a successful read: defaults would overwrite what is saved. */
export function optionsBody(read: Options | null, patch: Partial<Options>): string | null {
  if (!read) return null;
  const cur = { ...read, ...patch } as Options;
  return [`LOG_LEVEL=${cur.LOG_LEVEL ?? ''}`, `IPV6=${cur.IPV6 === '1' ? 1 : 0}`, `SNIFFER=${cur.SNIFFER === '0' ? 0 : 1}`].join('\n') + '\n';
}

export async function saveOptions(patch: Partial<Options>): Promise<boolean> {
  // r13 ⑧: read again when the last read failed; still unread, nothing is saved
  if (!optsRead) await loadOptions();
  const body = optionsBody(optsRead ? opts : null, patch);
  if (body === null) {
    toast('读取当前覆写设置失败，未保存（请稍后重试）', 'error');
    return false;
  }
  const r = await run(
    '正在保存覆写',
    async () => {
      try {
        return await postApply('options', body);
      } finally {
        await loadOptions();
      }
    },
    runLimitFor('options', {}, true, 1),
  );
  if (!r) return false;
  const undone = !r.ok || applyUndone(r);
  toast(applyResultText(r, undone ? '保存失败' : '已保存'), undone ? 'error' : 'success');
  return !undone;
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
