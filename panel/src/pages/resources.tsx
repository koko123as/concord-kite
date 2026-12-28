import { useEffect, useState } from 'preact/hooks';
import { getJson, post, type Resource } from '../api';
import { getRuleProviders, type RuleProvider, updateRuleProvider } from '../clash';
import { useRunning } from '../data';
import { ago, bytes, dateTime } from '../fmt';
import { getState, run, toast, usePending } from '../store';
import { Button, IconButton, ListItem, Page, Section, Spinner } from '../ui/kit';

export function Resources() {
  const running = useRunning();
  const geoBusy = usePending().includes('正在更新 Geo 数据');
  const [files, setFiles] = useState<Resource[] | null>(null);
  const [rp, setRp] = useState<RuleProvider[]>([]);
  const [rpBusy, setRpBusy] = useState('');
  const load = () =>
    getJson<Resource[]>('resources')
      .then(setFiles)
      .catch((e) => (setFiles([]), toast(e.message, 'error')));
  const loadRp = () =>
    getRuleProviders()
      .then((r) => setRp(Object.values(r.providers || {})))
      .catch((e) => {
        setRp([]);
        // no core, no rule providers: only an error of a running core is worth saying
        if (getState().status?.running) toast(`读取规则集合失败：${e instanceof Error ? e.message : String(e)}`, 'error');
      });
  useEffect(() => {
    load();
  }, []);
  useEffect(() => {
    if (running) loadRp();
  }, [running]);
  const updateGeo = async () => {
    const r = await run('正在更新 Geo 数据', () => post('geo_update'));
    if (r?.ok) toast(r.message || '已更新', 'success');
    load();
  };
  const updRp = async (n: string) => {
    setRpBusy(n);
    try {
      await updateRuleProvider(n);
      toast(`${n} 已更新`, 'success');
      loadRp();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), 'error');
    } finally {
      setRpBusy('');
    }
  };
  return (
    <Page title="资源" sub>
      <Section
        title="外部资源"
        icon="resources"
        trailing={
          <Button kind="text" onClick={updateGeo} disabled={geoBusy}>
            {geoBusy ? '更新中…' : '全部更新'}
          </Button>
        }
        footer="来自 MetaCubeX meta-rules-dat，sha256 校验后替换。"
      >
        {files === null ? (
          <ListItem title="加载中…" trailing={<Spinner size={20} />} />
        ) : files.length ? (
          files.map((f) => <ListItem key={f.name} icon="file" title={f.name} subtitle={`${bytes(f.size)} · ${dateTime(f.mtime)}`} />)
        ) : (
          <ListItem title="暂无数据" />
        )}
      </Section>
      {running && rp.length > 0 && (
        <Section title="规则集合" icon="rule">
          {rp.map((p) => (
            <ListItem
              key={p.name}
              icon="rule"
              title={p.name}
              subtitle={`${p.ruleCount} 条 · ${p.behavior} · ${p.vehicleType}${p.updatedAt ? ' · ' + ago(Math.floor(Date.parse(p.updatedAt) / 1000)) : ''}`}
              trailing={p.vehicleType === 'HTTP' ? <IconButton icon="sync" label="更新" spin={rpBusy === p.name} disabled={!!rpBusy} onClick={() => updRp(p.name)} /> : undefined}
            />
          ))}
        </Section>
      )}
    </Page>
  );
}
