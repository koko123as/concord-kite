import { useEffect, useState } from 'preact/hooks';
import { ApiError, applyFailed, applyResultText, getJson, getText, intervalOk, post, runLimitFor, URL_RE, type OkResult, type Profile, type Revision } from '../api';
import { profilesErr, refreshProfiles, refreshProxies, refreshStatus, useProfiles } from '../data';
import { ago, bytes, dateTime, daysLeft } from '../fmt';
import { back, go } from '../router';
import { getState, run, runOr, toast, usePending } from '../store';
import { Icon } from '../ui/icons';
import {
  Button,
  Chip,
  confirmDialog,
  Empty,
  Field,
  IconButton,
  inputDialog,
  ListItem,
  openSheet,
  optionsSheet,
  Page,
  Section,
  Segmented,
  SelectionBadge,
  SheetHeader,
  Spinner,
} from '../ui/kit';

// r13 #1: an add / update / select / delete / mode change whose apply did not keep it answers an
// error now (run() shows it); the apply failures handled here are the yaml / rules / script edits
function applyToast(r?: Partial<OkResult>, ok = '已保存') {
  if (!r) return;
  const a = r.apply;
  // N-5: an edit of the current profile that was undone says the files and the core apart
  if (applyFailed(a)) toast(applyResultText({ ok: true, ...r, message: undefined }, '应用失败'), 'error');
  // A2-4 (r14): the profile applied without its override script (gen.rs SCRIPT_NOT_RUN) is not
  // a green success
  else if (a?.message?.includes('覆写脚本未执行')) toast(a.message, 'error');
  else toast(a?.message || r.message || ok, 'success');
}

async function after() {
  await Promise.all([refreshProfiles(), refreshStatus()]);
  refreshProxies();
}

// ---------------------------------------------------------------- add / edit sheets
function AddSheet(props: { close: () => void }) {
  const [kind, setKind] = useState<'url' | 'yaml'>('url');
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [yaml, setYaml] = useState('');
  const [mode, setMode] = useState<'full' | 'nodes'>('full');
  const adding = usePending().includes('正在添加配置');
  const valid = kind === 'url' ? URL_RE.test(url.trim()) : yaml.trim().length > 0;
  const pickFile = () => {
    const i = document.createElement('input');
    i.type = 'file';
    i.accept = '.yaml,.yml,.txt,text/*';
    i.onchange = () => {
      const f = i.files?.[0];
      if (!f) return;
      f.text().then((t) => {
        setYaml(t);
        if (!name) setName(f.name.replace(/\.(ya?ml|txt)$/i, ''));
      });
    };
    i.click();
  };
  const save = async () => {
    const r = await run('正在添加配置', () => post('profile_add', { kind, name: name.trim(), mode }, kind === 'url' ? url.trim() : yaml), runLimitFor('profile_add'));
    if (r?.ok) {
      props.close();
      applyToast(r, '已添加');
      after();
    }
  };
  return (
    <>
      <SheetHeader
        title="添加配置"
        onClose={props.close}
        action={
          <Button disabled={!valid || adding} onClick={save}>
            {adding ? '添加中…' : '保存'}
          </Button>
        }
      />
      <div class="sheet-body">
        <Segmented
          value={kind}
          onChange={setKind}
          options={[
            { value: 'url', label: 'URL', icon: 'link' },
            { value: 'yaml', label: '文件', icon: 'file' },
          ]}
        />
        <div style={{ height: '16px' }} />
        <Field label="名称" value={name} onInput={setName} placeholder={kind === 'url' ? '留空时用订阅里的名称' : '本地配置'} />
        {kind === 'url' ? (
          <Field label="URL" value={url} onInput={setUrl} placeholder="https://…" autofocus mono error={url && !valid ? '请输入 http(s) 链接（不能有空格、引号、$ 或 \\）' : ''} />
        ) : (
          <>
            <Field label="配置内容（YAML）" value={yaml} onInput={setYaml} multiline rows={10} mono placeholder="粘贴 Clash / mihomo 配置" />
            <div class="gap-top">
              <Button kind="tonal" icon="file" onClick={pickFile}>
                选择文件
              </Button>
            </div>
          </>
        )}
        <div class="field gap-top">
          <span class="field-label">使用方式</span>
          <Segmented
            value={mode}
            onChange={setMode}
            options={[
              { value: 'full', label: '完整配置' },
              { value: 'nodes', label: '仅节点' },
            ]}
          />
          <span class="field-hint">{mode === 'full' ? '使用配置里的策略组和规则' : '只取节点，套用模块自带的策略组和规则'}</span>
        </div>
      </div>
    </>
  );
}

function EditSheet(props: { p: Profile; close: () => void }) {
  const p = props.p;
  const [name, setName] = useState(p.name);
  const [url, setUrl] = useState('');
  const [url0, setUrl0] = useState('');
  const [urlErr, setUrlErr] = useState('');
  const [iv, setIv] = useState(String(p.interval || 0));
  const [mode, setMode] = useState(p.mode === 'nodes' ? 'nodes' : 'full');
  // this form's own save; other module actions (a diagnosis, an update ...) do not block it
  const [saving, setSaving] = useState(false);
  const [saveErr, setSaveErr] = useState('');
  const loadUrl = () => {
    setUrlErr('');
    getJson<{ url: string }>('profile_get', { id: p.id })
      .then((r) => {
        setUrl(r.url || '');
        setUrl0(r.url || '');
      })
      .catch((e) => setUrlErr(e instanceof Error ? e.message : String(e)));
  };
  useEffect(() => {
    if (p.type === 'url') loadUrl();
  }, []);
  const nameBad = !name.trim();
  const ivBad = !intervalOk(iv);
  const urlBad = p.type === 'url' && !!url && !URL_RE.test(url.trim());
  const changes = () => {
    const q: Record<string, string> = { id: p.id };
    if (name.trim() && name.trim() !== p.name) q.name = name.trim();
    if (mode !== p.mode) q.mode = mode;
    if (p.type === 'url' && iv !== String(p.interval || 0)) q.interval = iv;
    const body = p.type === 'url' && url.trim() !== url0 && url.trim() ? url.trim() : '';
    return { q, body, dirty: Object.keys(q).length > 1 || !!body };
  };
  const { dirty } = changes();
  const invalid = nameBad || ivBad || urlBad;
  const save = async () => {
    const { q, body, dirty } = changes();
    if (!dirty) {
      props.close();
      return;
    }
    setSaving(true);
    setSaveErr('');
    // A2-5 (r14): a changed URL is downloaded in the same request; when that fails the daemon
    // keeps the saved settings and says so (500, saved: true, NetProxy host/subscriptions.go:158-161)
    const kept = { saved: false };
    const r = await runOr(
      '正在保存配置 ' + p.id,
      () =>
        post('profile_set', q, body).catch((e) => {
          if (e instanceof ApiError && e.body?.saved === true) kept.saved = true;
          throw e;
        }),
      runLimitFor('profile_set', q),
    );
    setSaving(false);
    if (r.ok && r.value?.ok) {
      props.close();
      applyToast(r.value);
      after();
    } else if (!r.ok && kept.saved) {
      // the settings are saved: the form closes, the list shows them, the error stays visible
      props.close();
      toast(r.error, 'error');
      after();
    } else if (!r.ok) {
      setSaveErr(r.error);
      toast(r.error, 'error');
    }
  };
  return (
    <>
      <SheetHeader
        title="编辑配置"
        onClose={props.close}
        action={
          <Button disabled={saving || invalid || !dirty} onClick={save}>
            {saving ? '保存中…' : '保存'}
          </Button>
        }
      />
      <div class="sheet-body">
        <Field label="名称" value={name} onInput={setName} error={nameBad ? '名称不能为空' : ''} />
        {p.type === 'url' && (
          <>
            <Field label="URL" value={url} onInput={setUrl} mono error={urlBad ? '请输入 http(s) 链接（不能有空格、引号、$ 或 \\）' : ''} placeholder={urlErr ? '没有读到当前链接，留空则不修改' : ''} />
            {urlErr && (
              <div class="op-error" role="alert">
                <span>读取订阅链接失败：{urlErr}</span>
                <button class="op-retry" onClick={loadUrl}>
                  重试
                </button>
              </div>
            )}
            <Field label="自动更新间隔（小时，0 = 关闭）" value={iv} onInput={(v) => setIv(v.replace(/\D/g, ''))} type="text" error={ivBad ? '请输入 0 到 8760 的整数' : ''} />
          </>
        )}
        <div class="field gap-top">
          <span class="field-label">使用方式</span>
          <Segmented
            value={mode}
            onChange={setMode}
            options={[
              { value: 'full', label: '完整配置' },
              { value: 'nodes', label: '仅节点' },
            ]}
          />
        </div>
        {saveErr && !saving && (
          <div class="op-error gap-top" role="alert">
            <span>保存失败：{saveErr}</span>
            <button class="op-retry" onClick={save}>
              重试
            </button>
          </div>
        )}
        {!dirty && !invalid && <p class="field-hint gap-top">没有改动</p>}
      </div>
    </>
  );
}

// ---------------------------------------------------------------- profile list (FlClash's ProfileItem)
function subtitle(p: Profile): string {
  const ui = p.userinfo;
  if (p.type === 'url' && ui && ui.total > 0) return `${bytes(ui.upload + ui.download)} / ${bytes(ui.total)}`;
  return `${p.type === 'url' ? '远程' : '本地'} · ${p.mode === 'full' ? '完整配置' : '仅节点'}`;
}

async function profileMenu(p: Profile) {
  const opts = [
    { value: 'edit', label: '编辑', icon: 'edit' },
    ...(p.type === 'url' ? [{ value: 'sync', label: '同步', icon: 'sync' }] : []),
    { value: 'rules', label: '自定义规则', icon: 'rule', sub: p.rules ? `${p.rules} 条` : undefined },
    { value: 'script', label: '脚本', icon: 'code', sub: p.script === 'remote' ? '远程' : p.script === 'local' ? '本地' : undefined },
    { value: 'yaml', label: p.type === 'url' ? '查看配置文件' : '编辑配置文件', icon: 'eye' },
    ...(p.type === 'url' ? [{ value: 'copy', label: '复制链接', icon: 'copy' }] : []),
    { value: 'delete', label: '删除', icon: 'trash', danger: true },
  ];
  const v = await optionsSheet({ title: p.name, options: opts });
  if (!v) return;
  if (v === 'edit') openSheet((c) => <EditSheet p={p} close={c} />);
  else if (v === 'sync') {
    const r = await run('正在更新配置', () => post('profile_update', { id: p.id }), runLimitFor('profile_update', { id: p.id }));
    if (r?.ok) applyToast(r, '已更新');
    after();
  } else if (v === 'rules' || v === 'script' || v === 'yaml') go('profiles', v, p.id);
  else if (v === 'copy') {
    try {
      const r = await getJson<{ url: string }>('profile_get', { id: p.id });
      await navigator.clipboard.writeText(r.url);
      toast('已复制', 'success');
    } catch (e) {
      toast(`复制失败：${e instanceof Error ? e.message : String(e)}`, 'error');
    }
  } else if (v === 'delete') {
    if (!(await confirmDialog({ title: '提示', message: `确定删除配置「${p.name}」？`, confirmText: '删除', destructive: true }))) return;
    const r = await run('正在删除', () => post('profile_delete', { id: p.id }), runLimitFor('profile_delete'));
    if (r?.ok) applyToast(r, '已删除');
    after();
  }
}

function ProfileItem(props: { p: Profile }) {
  const p = props.p;
  const switching = usePending().includes('正在切换配置');
  const ui = p.userinfo;
  const select = async () => {
    if (p.current || getState().pending.includes('正在切换配置')) return;
    const r = await run('正在切换配置', () => post('profile_select', { id: p.id }), runLimitFor('profile_select'));
    if (r?.ok) applyToast(r, '已切换');
    after();
  };
  const exp = ui?.expire ? daysLeft(ui.expire) : null;
  // A2-10 (r14): the card is no <button> (it held the 更多 button, and a disabled button passes no
  // click to what is inside it): while a switch runs only picking another profile is off, the
  // menus stay usable (NetProxy 无对照: its list rows keep their menus; the audit's fix)
  const busy = switching && !p.current;
  return (
    <div
      role="button"
      tabIndex={busy ? -1 : 0}
      aria-disabled={busy || undefined}
      class={`profile-item pressable ${p.current ? 'selected' : ''} ${busy ? 'disabled' : ''}`}
      onClick={select}
      onKeyDown={(e) => {
        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          select();
        }
      }}
      onContextMenu={(e) => {
        e.preventDefault();
        profileMenu(p);
      }}
    >
      <span class="profile-main">
        <span class="profile-title">
          <b>{p.name}</b>
          {exp !== null && <Chip tone={exp <= 0 ? 'error' : exp <= 7 ? 'warning' : 'plain'}>{exp <= 0 ? '已过期' : `${exp} 天`}</Chip>}
        </span>
        <span class="profile-sub">{subtitle(p)}</span>
      </span>
      <span class="profile-trail">
        {switching && !p.current ? null : <span>{ago(p.updated)}</span>}
        {p.current && <SelectionBadge size={24} />}
        <IconButton icon="more" label="更多" onClick={() => profileMenu(p)} />
      </span>
    </div>
  );
}

export function Profiles() {
  const { profiles, loaded } = useProfiles();
  const updatingAll = usePending().includes('正在更新全部配置');
  const add = () => openSheet((c) => <AddSheet close={c} />);
  const updateAll = async () => {
    const r = await run('正在更新全部配置', () => post('profile_update'), runLimitFor('profile_update'));
    if (r?.ok) applyToast(r, '已全部更新');
    after();
  };
  const hasUrl = profiles.some((p) => p.type === 'url');
  // A2-9 (r14): a first read that failed says so with 重试 instead of spinning forever (NetProxy
  // RoutingRulesViewModel.kt:214-227: a failed read is shown as the file's error)
  const loadErr = loaded ? '' : profilesErr();
  return (
    <Page
      title="配置"
      actions={[
        ...(hasUrl ? [{ icon: 'sync', label: '全部更新', onClick: updateAll, disabled: updatingAll, spin: updatingAll }] : []),
        { icon: 'history', label: '修订记录', onClick: () => go('profiles', 'revisions') },
        { icon: 'plus', label: '添加配置', onClick: add },
      ]}
    >
      {loadErr ? (
        <Empty icon="info" title="读取配置列表失败" desc={loadErr}>
          <Button kind="tonal" icon="sync" onClick={() => refreshProfiles()}>
            重试
          </Button>
        </Empty>
      ) : !loaded ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : !profiles.length ? (
        <Empty icon="profiles" title="没有配置" desc="添加一个订阅链接或配置文件">
          <Button icon="plus" onClick={add}>
            添加配置
          </Button>
        </Empty>
      ) : (
        <div class="profiles-grid">
          {profiles.map((p) => (
            <ProfileItem key={p.id} p={p} />
          ))}
        </div>
      )}
    </Page>
  );
}

// ---------------------------------------------------------------- custom rules (FlClash: 扩展 -> 规则)
const RULE_TYPES = ['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-REGEX', 'GEOSITE', 'IP-CIDR', 'IP-CIDR6', 'IP-SUFFIX', 'GEOIP', 'SRC-IP-CIDR', 'DST-PORT', 'SRC-PORT', 'PROCESS-NAME', 'RULE-SET', 'MATCH'];

/** A2-6 (r14): a rule's target: MATCH,TARGET or TYPE,PAYLOAD,TARGET[,params] */
function ruleTarget(f: string[]): string {
  return (f[0] === 'MATCH' ? f[1] : f[2]) ?? '';
}

function RulesPage(props: { id: string }) {
  const { profiles } = useProfiles();
  const p = profiles.find((x) => x.id === props.id);
  const [lines, setLines] = useState<string[] | null>(null);
  const [groups, setGroups] = useState<string[]>([]);
  const [raw, setRaw] = useState<string | null>(null);
  // A2-3 (r14): a failed read is not an empty list: nothing can be added, edited or saved until
  // the rules were read (NetProxy RoutingRulesViewModel.kt:214-227 readFile → requiresReload,
  // editable = hasDocuments && !requiresReload), the page offers 重试
  const [loadErr, setLoadErr] = useState('');
  const savingRules = usePending().includes('正在保存规则');
  const load = () => {
    setLoadErr('');
    getText('rules', { id: props.id })
      .then((t) => setLines(t.split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l.trim())))
      .catch((e) => (setLines(null), setLoadErr(e instanceof Error ? e.message : String(e))));
  };
  useEffect(() => {
    setLines(null);
    load();
    getJson<string[]>('groups', { id: props.id })
      .then(setGroups)
      .catch((e) => toast(`读取策略组名失败（规则目标只能手填）：${e instanceof Error ? e.message : String(e)}`, 'error'));
  }, [props.id]);
  const save = async (next: string[]) => {
    // A2-7 (r14): one save at a time: a second one would be built on the list before the first
    // one's change (NetProxy RoutingRulesViewModel.kt:78 editable = … && !isSaving)
    if (getState().pending.includes('正在保存规则')) return false;
    const r = await run('正在保存规则', () => post('rules', { id: props.id }, next.join('\n')), runLimitFor('rules'));
    if (!r) return false;
    applyToast(r);
    refreshProfiles();
    // A2-2 (r14): an apply that did not keep the rules put the file back (200 with restored and
    // the failed apply): the list stays as it was and the text editor stays open to fix the draft
    // (NetProxy RoutingRulesViewModel.kt:334-343: a failed apply keeps the old document and the
    // draft)
    if (!r.ok || r.restored || applyFailed(r.apply)) return false;
    setLines(next);
    return true;
  };
  const edit = async (idx: number | null) => {
    if (lines === null || getState().pending.includes('正在保存规则')) return;
    const cur = idx === null ? '' : lines[idx];
    const f = cur.split(',');
    // A2-6 (r14): TYPE,PAYLOAD,TARGET[,no-resolve…] (MATCH,TARGET): the target is the third field,
    // what follows it is kept (profile.rs put_rules takes [,no-resolve])
    const oldTarget = idx === null ? '' : ruleTarget(f);
    const extra = idx === null || f[0] === 'MATCH' ? [] : f.slice(3);
    let type = idx === null ? 'DOMAIN-SUFFIX' : f[0];
    if (idx === null) {
      const t = await optionsSheet({ title: '规则类型', options: RULE_TYPES.map((x) => ({ value: x, label: x })), value: type });
      if (!t) return;
      type = t;
    }
    let payload = '';
    if (type !== 'MATCH') {
      const v = await inputDialog({ title: type, label: '内容', value: idx === null ? '' : f[1] || '', placeholder: type.startsWith('IP') ? '1.2.3.0/24' : 'example.com', validate: (s) => (s.includes(',') || !s.trim() ? '不能为空，也不能含逗号' : '') });
      if (v === undefined) return;
      payload = v.trim();
    }
    // the group names could not be read (a=groups failed): the target is typed in, as the error
    // banner says, instead of an empty list to pick from
    const noComma = (s: string) => (s.includes(',') || !s.trim() ? '不能为空，也不能含逗号' : '');
    const picked = groups.length
      ? await optionsSheet({ title: '目标', options: groups.map((g) => ({ value: g, label: g })), value: oldTarget })
      : await inputDialog({ title: '目标', label: '策略组名（或 DIRECT / REJECT）', value: oldTarget, validate: noComma });
    const target = picked?.trim();
    if (!target) return;
    const line = type === 'MATCH' ? `MATCH,${target}` : [type, payload, target, ...(type === f[0] ? extra : [])].join(',');
    const next = [...lines];
    if (idx === null) next.unshift(line);
    else next[idx] = line;
    save(next);
  };
  const rowMenu = async (idx: number) => {
    if (lines === null || savingRules) return;
    const v = await optionsSheet({
      title: lines![idx],
      options: [
        { value: 'edit', label: '编辑', icon: 'edit' },
        { value: 'up', label: '上移', icon: 'up' },
        { value: 'delete', label: '删除', icon: 'trash', danger: true },
      ],
    });
    if (v === 'edit') edit(idx);
    else if (v === 'up' && idx > 0) {
      const n = [...lines!];
      [n[idx - 1], n[idx]] = [n[idx], n[idx - 1]];
      save(n);
    } else if (v === 'delete') save(lines!.filter((_, i) => i !== idx));
  };
  return (
    <Page
      title="自定义规则"
      sub
      actions={
        raw === null
          ? [
              { icon: 'code', label: '编辑文本', onClick: () => lines !== null && setRaw(lines.join('\n')), disabled: lines === null || savingRules },
              { icon: 'plus', label: '添加规则', onClick: () => edit(null), disabled: lines === null || savingRules },
            ]
          : []
      }
    >
      {p && <p class="counter">{p.name} · 排在配置自带规则前面，目标不在这个配置里的规则会被跳过</p>}
      {lines === null && loadErr ? (
        <Empty icon="info" title="读取自定义规则失败" desc={loadErr}>
          <Button kind="tonal" icon="sync" onClick={load}>
            重试
          </Button>
        </Empty>
      ) : lines === null ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : raw !== null ? (
        <>
          <Field label="每行一条，例如 DOMAIN-SUFFIX,example.com,DIRECT" value={raw} onInput={setRaw} multiline rows={16} mono />
          <div class="save-bar">
            <Button kind="tonal" onClick={() => setRaw(null)}>
              取消
            </Button>
            <Button
              disabled={savingRules}
              onClick={async () => {
                if (await save(raw.split('\n').map((l) => l.trim()).filter(Boolean))) setRaw(null);
              }}
            >
              保存
            </Button>
          </div>
        </>
      ) : !lines.length ? (
        <Empty icon="rule" title="没有自定义规则">
          <Button icon="plus" onClick={() => edit(null)} disabled={savingRules}>
            添加规则
          </Button>
        </Empty>
      ) : (
        <Section>
          {lines.map((l, i) => {
            const f = l.split(',');
            return (
              <ListItem
                key={i + l}
                class="no-lead"
                title={f.length > 2 ? f[1] : f[0]}
                subtitle={`${f[0]} → ${ruleTarget(f)}${f[0] !== 'MATCH' && f.length > 3 ? ` · ${f.slice(3).join(',')}` : ''}`}
                disabled={savingRules}
                onClick={() => rowMenu(i)}
                chevron
              />
            );
          })}
        </Section>
      )}
    </Page>
  );
}

// ---------------------------------------------------------------- script / yaml
function ScriptPage(props: { id: string }) {
  const [code, setCode] = useState<string | null>(null);
  const [url, setUrl] = useState('');
  // A2-3 (r14): a failed read is not an empty script: saving it would remove the script address
  // and code (profile.rs put_script), so the page offers 重试 and 保存 stays off until it was read
  // (NetProxy RoutingRulesViewModel.kt:214-227: a failed read leaves the file requiresReload, not
  // editable)
  const [loadErr, setLoadErr] = useState('');
  const savingScript = usePending().includes('正在保存脚本');
  const load = () => {
    setLoadErr('');
    getJson<{ code: string; url: string }>('script', { id: props.id })
      .then((r) => {
        setCode(r.code || '');
        setUrl(r.url || '');
      })
      .catch((e) => (setCode(null), setLoadErr(e instanceof Error ? e.message : String(e))));
  };
  useEffect(() => {
    setCode(null);
    load();
  }, [props.id]);
  const u = url.trim();
  // r13 #11: the address passes the daemon's check (profile.rs check_url), and with an address the
  // code is not sent: concordd refuses both at once (the code shown is the downloaded script)
  const urlBad = !!u && !URL_RE.test(u);
  const save = async () => {
    if (code === null) return;
    const r = await run('正在保存脚本', () => post('script', { id: props.id, url: u }, u ? '' : code || ''), runLimitFor('script', { url: u }));
    if (r?.ok) {
      applyToast(r);
      refreshProfiles();
    }
  };
  return (
    <Page title="脚本" sub actions={[{ icon: 'check', label: '保存', onClick: save, disabled: code === null || savingScript || urlBad }]}>
      {code === null && loadErr ? (
        <Empty icon="info" title="读取脚本失败" desc={loadErr}>
          <Button kind="tonal" icon="sync" onClick={load}>
            重试
          </Button>
        </Empty>
      ) : code === null ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : (
        <>
          <Field
            label="远程脚本 URL（留空则用下面的代码）"
            value={url}
            onInput={setUrl}
            mono
            placeholder="https://…/script.js"
            error={urlBad ? '请输入 http(s) 链接（不能有空格、引号、$ 或 \\）' : ''}
          />
          <Field
            label="代码：function main(config) { return config }"
            value={code}
            onInput={setCode}
            multiline
            rows={18}
            mono
            hint={u ? '已填写远程地址：保存时下载远程脚本，这里的代码不会保存' : undefined}
          />
        </>
      )}
    </Page>
  );
}

function YamlPage(props: { id: string }) {
  const { profiles } = useProfiles();
  const p = profiles.find((x) => x.id === props.id);
  const [text, setText] = useState<string | null>(null);
  const savingYaml = usePending().includes('正在保存配置文件');
  useEffect(() => {
    getText('profile_yaml', { id: props.id })
      .then(setText)
      .catch((e) => (setText(''), toast(e.message, 'error')));
  }, [props.id]);
  const save = async () => {
    const r = await run('正在保存配置文件', () => post('profile_yaml', { id: props.id }, text || ''), runLimitFor('profile_yaml'));
    if (r?.ok) {
      applyToast(r);
      after();
    }
  };
  const editable = p?.type !== 'url';
  return (
    <Page title={p?.name || '配置文件'} sub actions={editable ? [{ icon: 'check', label: '保存', onClick: save, disabled: text === null || savingYaml }] : []}>
      {text === null ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : editable ? (
        <Field label="config.yaml" value={text} onInput={setText} multiline rows={24} mono />
      ) : (
        <>
          <p class="counter">订阅下载的配置（只读，更新订阅时会被替换）</p>
          <pre class="pre">{text || '（空）'}</pre>
        </>
      )}
    </Page>
  );
}

// ---------------------------------------------------------------- revisions
function RevisionsPage() {
  const [list, setList] = useState<Revision[] | null>(null);
  const { profiles } = useProfiles();
  const curName = profiles.find((x) => x.current)?.name || '';
  // A2-8 (r14): a rollback puts another profile's revision into the core without changing the
  // current profile: said before and after it (NetProxy 无对照: it keeps no revisions)
  const other = (r?: Revision) => !!r && !!r.profile && !!curName && r.profile !== curName;
  const running = list?.find((r) => r.current);
  const load = () =>
    getJson<Revision[]>('revisions')
      .then(setList)
      .catch((e) => (setList([]), toast(e.message, 'error')));
  useEffect(() => {
    load();
  }, []);
  const how: Record<string, string> = { apply: '应用', start: '启动', rollback: '回滚', reload: '热重载' };
  const rollback = async (r: Revision) => {
    if (r.current) return;
    if (!(await confirmDialog({ title: '回滚', message: `回滚到 ${dateTime(r.ts)} 的配置？下次应用或重启核心时会重新生成。${other(r) ? `这条修订来自配置「${r.profile}」，配置列表里的当前配置仍是「${curName}」。` : ''}`, confirmText: '回滚' }))) return;
    const res = await run('正在回滚', () => post('revisions', { ts: r.ts }), runLimitFor('revisions'));
    if (res?.ok) toast(res.message || '已回滚', 'success');
    load();
    refreshStatus();
    refreshProfiles();
    refreshProxies();
  };
  return (
    <Page title="修订记录" sub>
      <p class="counter">核心接受过的配置，点一条回滚</p>
      {other(running) && (
        <p class="counter">
          核心正在运行回滚的修订（来自配置「{running!.profile}」），当前配置「{curName}」下次应用或重启核心时才会重新生成
        </p>
      )}
      {list === null ? (
        <div class="loading-full">
          <Spinner size={32} />
        </div>
      ) : !list.length ? (
        <Empty icon="history" title="暂无数据" />
      ) : (
        <Section>
          {list.map((r) => (
            <ListItem key={r.ts} icon="history" title={dateTime(r.ts)} subtitle={[how[r.how] || r.how, r.profile, bytes(r.size)].filter(Boolean).join(' · ')} checked={r.current} onClick={() => rollback(r)} />
          ))}
        </Section>
      )}
    </Page>
  );
}

export function ProfilePage(props: { page: string; arg: string }) {
  if (props.page === 'rules') return <RulesPage id={props.arg} />;
  if (props.page === 'script') return <ScriptPage id={props.arg} />;
  if (props.page === 'yaml') return <YamlPage id={props.arg} />;
  if (props.page === 'revisions') return <RevisionsPage />;
  back();
  return null;
}

export { Icon };
