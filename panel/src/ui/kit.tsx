// FlClash-like building blocks (prism_ui look): page scaffold, cards, grouped lists, switches,
// chips, segmented buttons, dialogs and sheets. Animations kept to short fades / slides.
import type { ComponentChildren, JSX } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from './icons';
import { back } from '../router';

const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ');

// ---------------------------------------------------------------- scaffold
export interface Action {
  icon: string;
  label: string;
  onClick: () => void;
  disabled?: boolean;
  spin?: boolean;
}

export function Page(props: {
  title: string;
  sub?: boolean; // a pushed page: back button, no dock room
  actions?: Action[];
  children: ComponentChildren;
  class?: string;
  flush?: boolean; // body without side padding
}) {
  return (
    <div class={cx('page', props.sub && 'page-sub', props.class)}>
      <header class="bar">
        {props.sub && (
          <button class="bar-btn" aria-label="返回" onClick={back}>
            <Icon name="chevronLeft" />
          </button>
        )}
        <h1 class="bar-title">{props.title}</h1>
        <div class="bar-actions">
          {props.actions?.map((a) => (
            <button key={a.label} class={cx('bar-btn', a.spin && 'spinning')} aria-label={a.label} title={a.label} disabled={a.disabled} onClick={a.onClick}>
              <Icon name={a.icon} />
            </button>
          ))}
        </div>
      </header>
      <div class={cx('page-body', props.flush && 'flush')}>{props.children}</div>
    </div>
  );
}

// ---------------------------------------------------------------- cards
export function Card(props: {
  children: ComponentChildren;
  class?: string;
  onClick?: () => void;
  selected?: boolean;
  style?: JSX.CSSProperties;
  radius?: number;
}) {
  const Tag = props.onClick ? 'button' : 'div';
  return (
    <Tag
      class={cx('card', props.onClick && 'pressable', props.selected && 'selected', props.class)}
      onClick={props.onClick}
      style={{ ...(props.radius ? { borderRadius: `${props.radius}px` } : {}), ...props.style }}
    >
      {props.children}
    </Tag>
  );
}

export function InfoHeader(props: { icon: string; title: string; badge?: ComponentChildren; children?: ComponentChildren; onClick?: () => void }) {
  return (
    <div class="info-header" onClick={props.onClick}>
      <Icon name={props.icon} size={20} />
      <span class="info-title">{props.title}</span>
      {props.badge}
      <span class="info-trail">{props.children}</span>
    </div>
  );
}

// ---------------------------------------------------------------- grouped lists
export function Section(props: { title?: string; icon?: string; children: ComponentChildren; trailing?: ComponentChildren; footer?: string }) {
  return (
    <section class="section">
      {props.title && (
        <div class="section-header">
          {props.icon && <Icon name={props.icon} size={22} />}
          <span>{props.title}</span>
          {props.trailing && <span class="section-trail">{props.trailing}</span>}
        </div>
      )}
      <div class="group">{props.children}</div>
      {props.footer && <p class="section-footer">{props.footer}</p>}
    </section>
  );
}

export function ListItem(props: {
  icon?: string;
  leading?: ComponentChildren;
  title: ComponentChildren;
  subtitle?: ComponentChildren;
  value?: ComponentChildren;
  trailing?: ComponentChildren;
  chevron?: boolean;
  checked?: boolean;
  danger?: boolean;
  disabled?: boolean;
  onClick?: () => void;
  class?: string;
}) {
  const Tag = props.onClick ? 'button' : 'div';
  return (
    <Tag class={cx('row', props.onClick && 'pressable', props.danger && 'danger', props.disabled && 'disabled', props.class)} onClick={props.disabled ? undefined : props.onClick} disabled={props.disabled}>
      {props.icon && <span class="row-lead"><Icon name={props.icon} /></span>}
      {props.leading && <span class="row-lead">{props.leading}</span>}
      <span class="row-main">
        <span class="row-title">{props.title}</span>
        {props.subtitle !== undefined && props.subtitle !== '' && <span class="row-sub">{props.subtitle}</span>}
      </span>
      {props.value !== undefined && <span class="row-value">{props.value}</span>}
      {props.trailing}
      {props.checked && <span class="row-check"><Icon name="check" /></span>}
      {props.chevron && <span class="row-chev"><Icon name="chevronRight" size={20} /></span>}
    </Tag>
  );
}

export function SwitchItem(props: { icon?: string; title: string; subtitle?: ComponentChildren; value: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <ListItem
      icon={props.icon}
      title={props.title}
      subtitle={props.subtitle}
      disabled={props.disabled}
      onClick={() => props.onChange(!props.value)}
      trailing={<Switch value={props.value} />}
    />
  );
}

export function Switch(props: { value: boolean; onChange?: (v: boolean) => void; disabled?: boolean }) {
  return (
    <span
      class={cx('switch', props.value && 'on', props.disabled && 'disabled')}
      role="switch"
      aria-checked={props.value}
      onClick={
        props.onChange
          ? (e) => {
              e.stopPropagation();
              if (!props.disabled) props.onChange!(!props.value);
            }
          : undefined
      }
    >
      <i />
    </span>
  );
}

// ---------------------------------------------------------------- small parts
export function Chip(props: { children: ComponentChildren; tone?: 'plain' | 'success' | 'primary' | 'error' | 'warning'; dot?: boolean; class?: string }) {
  return (
    <span class={cx('chip', `chip-${props.tone || 'plain'}`, props.class)}>
      {props.dot && <i class="chip-dot" />}
      {props.children}
    </span>
  );
}

export function Segmented<T extends string>(props: { options: { value: T; label: string; icon?: string }[]; value: T; onChange: (v: T) => void; stacked?: boolean; disabled?: boolean }) {
  return (
    <div class={cx('segs', props.stacked && 'stacked')}>
      {props.options.map((o) => (
        <button key={o.value} class={cx('seg', o.value === props.value && 'on')} disabled={props.disabled} onClick={() => props.onChange(o.value)}>
          {o.icon && <Icon name={o.icon} size={props.stacked ? 22 : 20} />}
          <span>{o.label}</span>
        </button>
      ))}
    </div>
  );
}

export function Button(props: { children: ComponentChildren; kind?: 'filled' | 'tonal' | 'text' | 'danger'; onClick?: () => void; disabled?: boolean; icon?: string; class?: string; type?: 'button' | 'submit' }) {
  return (
    <button type={props.type || 'button'} class={cx('btn', `btn-${props.kind || 'filled'}`, props.class)} onClick={props.onClick} disabled={props.disabled}>
      {props.icon && <Icon name={props.icon} size={20} />}
      <span>{props.children}</span>
    </button>
  );
}

export function IconButton(props: { icon: string; label: string; onClick?: (e: MouseEvent) => void; disabled?: boolean; tonal?: boolean; spin?: boolean; size?: number; class?: string }) {
  return (
    <button
      class={cx('icon-btn', props.tonal && 'tonal', props.spin && 'spinning', props.class)}
      aria-label={props.label}
      title={props.label}
      disabled={props.disabled}
      onClick={(e) => {
        e.stopPropagation();
        props.onClick?.(e);
      }}
    >
      <Icon name={props.icon} size={props.size || 20} />
    </button>
  );
}

export function SelectionBadge(props: { size?: number }) {
  const s = props.size || 22;
  return (
    <span class="sel-badge" style={{ width: `${s}px`, height: `${s}px` }}>
      <Icon name="check" size={s - 6} />
    </span>
  );
}

export function Spinner(props: { size?: number }) {
  const s = props.size || 24;
  return <span class="spinner" style={{ width: `${s}px`, height: `${s}px` }} />;
}

export function Progress(props: { value: number }) {
  const v = Math.max(0, Math.min(1, props.value));
  return (
    <span class="progress">
      <i style={{ width: `${v * 100}%` }} />
    </span>
  );
}

export function Empty(props: { icon?: string; title: string; desc?: string; children?: ComponentChildren }) {
  return (
    <div class="empty">
      <span class="empty-icon"><Icon name={props.icon || 'info'} size={36} /></span>
      <p class="empty-title">{props.title}</p>
      {props.desc && <p class="empty-desc">{props.desc}</p>}
      {props.children}
    </div>
  );
}

export function SearchField(props: { value: string; onInput: (v: string) => void; placeholder?: string }) {
  return (
    <label class="search">
      <Icon name="search" size={20} />
      <input value={props.value} placeholder={props.placeholder || '搜索'} onInput={(e) => props.onInput((e.target as HTMLInputElement).value)} />
      {props.value && (
        <button class="search-clear" aria-label="清除" onClick={() => props.onInput('')}>
          <Icon name="close" size={18} />
        </button>
      )}
    </label>
  );
}

export function Field(props: {
  label: string;
  value: string;
  onInput: (v: string) => void;
  placeholder?: string;
  multiline?: boolean;
  rows?: number;
  type?: string;
  mono?: boolean;
  autofocus?: boolean;
  hint?: string;
  error?: string;
  name?: string;
}) {
  const ref = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  useEffect(() => {
    if (props.autofocus) setTimeout(() => ref.current?.focus(), 50);
  }, []);
  const common = {
    ref,
    name: props.name,
    value: props.value,
    placeholder: props.placeholder,
    spellcheck: false,
    autocomplete: 'off',
    autocapitalize: 'off' as const,
    onInput: (e: Event) => props.onInput((e.target as HTMLInputElement).value),
    class: cx('field-input', props.mono && 'mono'),
  };
  return (
    <label class={cx('field', props.error && 'has-error')}>
      <span class="field-label">{props.label}</span>
      {props.multiline ? <textarea {...common} rows={props.rows || 6} /> : <input {...common} type={props.type || 'text'} />}
      {(props.error || props.hint) && <span class="field-hint">{props.error || props.hint}</span>}
    </label>
  );
}

// ---------------------------------------------------------------- overlays
interface Overlay {
  id: number;
  node: (close: () => void) => ComponentChildren;
  kind: 'dialog' | 'sheet';
}
let overlays: Overlay[] = [];
const ovListeners = new Set<() => void>();
let ovId = 0;

function pushOverlay(kind: Overlay['kind'], node: Overlay['node']): () => void {
  const o = { id: ++ovId, node, kind };
  overlays = [...overlays, o];
  ovListeners.forEach((l) => l());
  return () => {
    overlays = overlays.filter((x) => x.id !== o.id);
    ovListeners.forEach((l) => l());
  };
}

export function OverlayHost() {
  const [, setN] = useState(0);
  useEffect(() => {
    const l = () => setN((n) => n + 1);
    ovListeners.add(l);
    return () => {
      ovListeners.delete(l);
    };
  }, []);
  return (
    <>
      {overlays.map((o) => {
        let close = () => {};
        close = () => {
          overlays = overlays.filter((x) => x.id !== o.id);
          ovListeners.forEach((l) => l());
        };
        return (
          <div key={o.id} class={cx('scrim', o.kind === 'sheet' && 'scrim-sheet')} onClick={(e) => e.target === e.currentTarget && close()}>
            {o.node(close)}
          </div>
        );
      })}
    </>
  );
}

export function DialogBox(props: { title: string; children?: ComponentChildren; actions: ComponentChildren; wide?: boolean }) {
  return (
    <div class={cx('dialog', props.wide && 'dialog-wide')} role="dialog" aria-label={props.title}>
      <h2 class="dialog-title">{props.title}</h2>
      {props.children && <div class="dialog-body">{props.children}</div>}
      <div class="dialog-actions">{props.actions}</div>
    </div>
  );
}

export function confirmDialog(o: { title: string; message: ComponentChildren; confirmText?: string; destructive?: boolean; cancelText?: string | false }): Promise<boolean> {
  return new Promise((res) => {
    const close = pushOverlay('dialog', (c) => (
      <DialogBox
        title={o.title}
        actions={
          <>
            {o.cancelText !== false && (
              <Button kind="tonal" onClick={() => (c(), res(false))}>
                {o.cancelText || '取消'}
              </Button>
            )}
            <Button kind={o.destructive ? 'danger' : 'filled'} onClick={() => (c(), res(true))}>
              {o.confirmText || '确定'}
            </Button>
          </>
        }
      >
        <div class="dialog-msg">{o.message}</div>
      </DialogBox>
    ));
    void close;
  });
}

export function messageDialog(title: string, message: ComponentChildren): Promise<boolean> {
  return confirmDialog({ title, message, cancelText: false, confirmText: '好' });
}

function InputBody(props: {
  o: { title: string; label: string; value?: string; placeholder?: string; multiline?: boolean; mono?: boolean; hint?: string; validate?: (v: string) => string };
  close: () => void;
  res: (v: string | undefined) => void;
}) {
  const [v, setV] = useState(props.o.value || '');
  const err = props.o.validate ? props.o.validate(v) : '';
  return (
    <DialogBox
      title={props.o.title}
      wide={props.o.multiline}
      actions={
        <>
          <Button kind="tonal" onClick={() => (props.close(), props.res(undefined))}>
            取消
          </Button>
          <Button disabled={!!err} onClick={() => (props.close(), props.res(v))}>
            确定
          </Button>
        </>
      }
    >
      <Field label={props.o.label} value={v} onInput={setV} placeholder={props.o.placeholder} multiline={props.o.multiline} mono={props.o.mono} hint={props.o.hint} error={v ? err : ''} autofocus />
    </DialogBox>
  );
}

export function inputDialog(o: { title: string; label: string; value?: string; placeholder?: string; multiline?: boolean; mono?: boolean; hint?: string; validate?: (v: string) => string }): Promise<string | undefined> {
  return new Promise((res) => {
    pushOverlay('dialog', (c) => <InputBody o={o} close={c} res={res} />);
  });
}

export interface SheetOption<T> {
  value: T;
  label: string;
  sub?: string;
  icon?: string;
  danger?: boolean;
}

export function optionsSheet<T>(o: { title?: string; options: SheetOption<T>[]; value?: T }): Promise<T | undefined> {
  return new Promise((res) => {
    let done = false;
    const close = pushOverlay('sheet', (c) => (
      <div class="sheet" role="dialog">
        <span class="sheet-grip" />
        {o.title && <h2 class="sheet-title">{o.title}</h2>}
        <div class="group sheet-group">
          {o.options.map((op) => (
            <ListItem
              key={String(op.value)}
              icon={op.icon}
              title={op.label}
              subtitle={op.sub}
              danger={op.danger}
              checked={o.value !== undefined && op.value === o.value}
              onClick={() => {
                done = true;
                c();
                res(op.value);
              }}
            />
          ))}
        </div>
      </div>
    ));
    // resolve undefined when dismissed by the scrim
    const iv = setInterval(() => {
      if (!overlays.some((x) => x.kind === 'sheet') && !done) {
        clearInterval(iv);
        res(undefined);
      } else if (done) clearInterval(iv);
    }, 200);
    void close;
  });
}

/** A full-screen form sheet (FlClash's form sheet): title, close, save. */
export function openSheet(render: (close: () => void) => ComponentChildren): () => void {
  return pushOverlay('sheet', (c) => <div class="sheet sheet-tall" role="dialog">{render(c)}</div>);
}

export function SheetHeader(props: { title: string; onClose: () => void; action?: ComponentChildren }) {
  return (
    <div class="sheet-header">
      <button class="bar-btn" aria-label="关闭" onClick={props.onClose}>
        <Icon name="close" />
      </button>
      <h2 class="sheet-title">{props.title}</h2>
      <span class="sheet-action">{props.action}</span>
    </div>
  );
}

export { cx };
