import { useEffect, useRef, useState } from 'preact/hooks';
import { stream } from '../clash';
import { useRunning } from '../data';
import { Chip, Empty, Page, SearchField, Segmented } from '../ui/kit';

interface Line {
  id: number;
  type: string;
  payload: string;
  time: string;
}

const LEVELS = ['debug', 'info', 'warning', 'error'] as const;
type Level = (typeof LEVELS)[number];
const tone: Record<string, 'plain' | 'primary' | 'warning' | 'error'> = { debug: 'plain', info: 'primary', warning: 'warning', error: 'error' };

// lines kept across visits while the panel stays open (FlClash keeps its log buffer too)
let buffer: Line[] = [];
let seq = 0;

export function Logs() {
  const running = useRunning();
  const [level, setLevel] = useState<Level>('info');
  const [lines, setLines] = useState<Line[]>(buffer);
  const [q, setQ] = useState('');
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  pausedRef.current = paused;
  useEffect(() => {
    if (!running) return;
    return stream<{ type: string; payload: string }>(`/logs?level=${level}`, (d) => {
      const t = new Date();
      const p = (x: number) => String(x).padStart(2, '0');
      buffer = [{ id: ++seq, type: d.type, payload: d.payload, time: `${p(t.getHours())}:${p(t.getMinutes())}:${p(t.getSeconds())}` }, ...buffer].slice(0, 1000);
      if (!pausedRef.current) setLines(buffer);
    });
  }, [running, level]);
  const s = q.toLowerCase();
  const shown = s ? lines.filter((l) => l.payload.toLowerCase().includes(s)) : lines;
  return (
    <Page
      title="日志"
      sub
      actions={[
        { icon: paused ? 'play' : 'pause', label: paused ? '继续' : '暂停', onClick: () => (setPaused(!paused), paused && setLines(buffer)) },
        { icon: 'trash', label: '清空', onClick: () => ((buffer = []), setLines([])) },
      ]}
    >
      {!running ? (
        <Empty icon="logs" title="核心没有运行" desc="模块和核心的日志文件在「工具 → 模块日志」" />
      ) : (
        <>
          <div class="toolbar">
            <SearchField value={q} onInput={setQ} placeholder="搜索日志" />
          </div>
          <Segmented value={level} onChange={setLevel} options={LEVELS.map((l) => ({ value: l, label: l }))} />
          <p class="counter gap-top">{shown.length} 条</p>
          {!shown.length ? (
            <Empty icon="logs" title="暂无日志" />
          ) : (
            <div class="stack">
              {shown.slice(0, 400).map((l) => (
                <div key={l.id} class="log-item">
                  <span class="log-head">
                    <Chip tone={tone[l.type] || 'plain'}>{l.type}</Chip>
                    {l.time}
                  </span>
                  <span class="log-text">{l.payload}</span>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </Page>
  );
}
