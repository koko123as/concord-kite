// Number / time formatting (FlClash's traffic units: B, KB, MB, GB, TB with one decimal).
export function bytes(n: number | undefined): string {
  return bytesParts(n).join(' ');
}

export function bytesParts(n: number | undefined): [string, string] {
  let v = Number(n) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  const s = i === 0 ? String(Math.round(v)) : v >= 100 ? v.toFixed(0) : v.toFixed(1);
  return [s, u[i]];
}

export function speedParts(n: number | undefined): [string, string] {
  const [v, u] = bytesParts(n);
  return [v, `${u}/s`];
}

export function ago(sec: number): string {
  if (!sec) return '从未';
  const d = Math.floor(Date.now() / 1000) - sec;
  if (d < 60) return '刚刚';
  if (d < 3600) return `${Math.floor(d / 60)} 分钟前`;
  if (d < 86400) return `${Math.floor(d / 3600)} 小时前`;
  if (d < 86400 * 30) return `${Math.floor(d / 86400)} 天前`;
  const t = new Date(sec * 1000);
  const p = (x: number) => String(x).padStart(2, '0');
  return t.getFullYear() === new Date().getFullYear() ? `${p(t.getMonth() + 1)}-${p(t.getDate())}` : `${t.getFullYear()}-${p(t.getMonth() + 1)}`;
}

export function date(sec: number): string {
  const t = new Date(sec * 1000);
  const p = (x: number) => String(x).padStart(2, '0');
  return `${t.getFullYear()}-${p(t.getMonth() + 1)}-${p(t.getDate())}`;
}

export function dateTime(sec: number): string {
  const t = new Date(sec * 1000);
  const p = (x: number) => String(x).padStart(2, '0');
  return `${p(t.getMonth() + 1)}-${p(t.getDate())} ${p(t.getHours())}:${p(t.getMinutes())}`;
}

export function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const p = (x: number) => String(x).padStart(2, '0');
  return `${p(h)}:${p(m)}:${p(s % 60)}`;
}

export function daysLeft(expire: number): number {
  return Math.ceil((expire * 1000 - Date.now()) / 86400000);
}
