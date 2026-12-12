import { AlertTriangle, Inbox, Loader2, X } from "lucide-react";
import { useEffect, type ReactNode } from "react";
import { ApiError, type AgentState, type Severity, type Source } from "../lib/api";
import { SEV_COLOR, STATE_COLOR, STATE_LABEL } from "../lib/tokens";

export function Panel({ title, index, right, children, className = "", pad = true }: { title?: string; index?: string; right?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={`hud ${className}`}>
      {title && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
          <div className="flex items-baseline gap-2.5">
            {index && <span className="num text-[10px] text-cyan/80">{index}</span>}
            <h2 className="font-display text-[13px] font-medium uppercase tracking-[0.14em] text-ice">{title}</h2>
          </div>
          {right}
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function PageHeader({ eyebrow, title, subtitle, actions }: { eyebrow: string; title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div>
        <div className="label text-cyan/80">{eyebrow}</div>
        <h1 className="mt-1 font-display text-2xl font-medium tracking-tight sm:text-3xl">{title}</h1>
        {subtitle && <p className="mt-1 max-w-2xl text-sm text-silver">{subtitle}</p>}
      </div>
      <div className="flex flex-wrap gap-2">{actions}</div>
    </div>
  );
}

export function SevTag({ severity }: { severity: Severity | string }) {
  const c = SEV_COLOR[severity as Severity] ?? "#8D9AAA";
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-widest" style={{ color: c }}>
      <span aria-hidden className="inline-block h-2 w-2 rotate-45" style={{ background: severity === "critical" ? c : "transparent", border: `1px solid ${c}` }} />
      {severity}
    </span>
  );
}

export function StateGlyph({ state, size = 10, showLabel = false }: { state: AgentState; size?: number; showLabel?: boolean }) {
  const c = STATE_COLOR[state];
  return (
    <span className="inline-flex items-center gap-2" data-state={state}>
      <span className="relative inline-flex items-center justify-center" style={{ width: size + 6, height: size + 6 }} aria-hidden>
        {state === "processing" && <span className="absolute inset-0 animate-ring rounded-full border" style={{ borderColor: c }} />}
        {state === "idle" && <span className="rounded-full border" style={{ width: size, height: size, borderColor: c }} />}
        {state === "processing" && <span className="rounded-full" style={{ width: size - 2, height: size - 2, background: c }} />}
        {state === "completed" && <span className="rotate-45" style={{ width: size - 1, height: size - 1, background: c }} />}
        {state === "warning" && <span className="animate-flicker" style={{ width: 0, height: 0, borderLeft: `${size / 2}px solid transparent`, borderRight: `${size / 2}px solid transparent`, borderBottom: `${size}px solid ${c}` }} />}
        {state === "error" && <span className="relative block" style={{ width: size, height: size }}><span className="absolute inset-x-0 top-1/2 h-px rotate-45" style={{ background: c, height: 2 }} /><span className="absolute inset-x-0 top-1/2 h-px -rotate-45" style={{ background: c, height: 2 }} /></span>}
      </span>
      {showLabel && <span className="font-mono text-[10px] uppercase tracking-widest" style={{ color: c }}>{STATE_LABEL[state]}</span>}
    </span>
  );
}

export function SourceTag({ source }: { source: Source | string }) {
  return source === "demo"
    ? <span title="Synthetic demonstration data — not a verified detection" className="border border-violet/50 px-1.5 py-px font-mono text-[9px] uppercase tracking-widest text-violet">Demo</span>
    : <span title="Derived from uploaded scan/inventory data" className="border border-ok/40 px-1.5 py-px font-mono text-[9px] uppercase tracking-widest text-ok">Scan</span>;
}

export function Stat({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: string }) {
  return (
    <div className="min-w-0">
      <div className="label">{label}</div>
      <div className="num mt-1 text-3xl font-light leading-none" style={{ color: tone }}>{value}</div>
      {sub && <div className="mt-1.5 truncate text-xs text-silver">{sub}</div>}
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div role="status" className="flex items-center gap-3 p-6 font-mono text-xs uppercase tracking-widest text-silver">
      <Loader2 className="h-4 w-4 animate-spin text-cyan" /> {label}…
    </div>
  );
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const e = error instanceof ApiError ? error : null;
  return (
    <div role="alert" className="border border-crit/40 bg-crit/5 p-5">
      <div className="flex items-center gap-2 font-display text-sm uppercase tracking-widest text-crit"><AlertTriangle className="h-4 w-4" /> {e && e.status === 403 ? "Access denied" : "Request failed"}</div>
      <p className="mt-2 text-sm text-ice/90">{e?.message ?? "Something went wrong while loading this data."}</p>
      {e && e.status > 0 && <p className="num mt-1 text-[11px] text-silver">HTTP {e.status}</p>}
      {retry && <button className="btn mt-3" onClick={retry}>Retry</button>}
    </div>
  );
}

export function Empty({ title, hint, action, icon }: { title: string; hint?: ReactNode; action?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="grid-bg flex flex-col items-center justify-center gap-2 border border-dashed border-line px-6 py-12 text-center">
      <div className="text-silver/70">{icon ?? <Inbox className="h-7 w-7" />}</div>
      <div className="font-display text-sm uppercase tracking-widest">{title}</div>
      {hint && <div className="max-w-md text-sm text-silver">{hint}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function Drawer({ open, onClose, title, children, width = "max-w-2xl" }: { open: boolean; onClose: () => void; title: string; children: ReactNode; width?: string }) {
  useEffect(() => {
    if (!open) return;
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true" aria-label={title}>
      <button aria-label="Close panel" className="absolute inset-0 bg-obsidian/70 backdrop-blur-[2px]" onClick={onClose} />
      <div className={`relative h-full w-full ${width} overflow-y-auto border-l border-cyan/30 bg-space`}>
        <div className="sticky top-0 z-10 flex items-center justify-between border-b border-line bg-space/95 px-5 py-3 backdrop-blur">
          <h2 className="font-display text-sm uppercase tracking-[0.14em]">{title}</h2>
          <button onClick={onClose} aria-label="Close" className="text-silver hover:text-ice"><X className="h-4 w-4" /></button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: string; count?: number }[]; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="flex flex-wrap gap-px border-b border-line">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}
          className={`px-4 py-2 font-mono text-[11px] uppercase tracking-widest transition-colors ${value === t.id ? "border-b-2 border-cyan text-cyan" : "text-silver hover:text-ice"}`}>
          {t.label}{t.count != null && <span className="num ml-2 text-silver">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Select({ value, onChange, options, label }: { value: string; onChange: (v: string) => void; options: { v: string; l: string }[]; label: string }) {
  return (
    <label className="inline-flex items-center gap-2">
      <span className="label">{label}</span>
      <select className="field w-auto py-1.5" value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => <option key={o.v} value={o.v}>{o.l}</option>)}
      </select>
    </label>
  );
}

export function Json({ data, max = 400 }: { data: unknown; max?: number }) {
  return <pre className="num max-h-[400px] overflow-auto whitespace-pre-wrap break-words border border-line bg-obsidian/60 p-3 text-[11px] leading-relaxed text-ice/85" style={{ maxHeight: max }}>{JSON.stringify(data, null, 2)}</pre>;
}

export function Bar({ value, max, color = "#00E5FF" }: { value: number; max: number; color?: string }) {
  return <div className="h-1 w-full bg-white/5"><div className="h-full" style={{ width: `${max ? Math.min(100, (value / max) * 100) : 0}%`, background: color }} /></div>;
}
