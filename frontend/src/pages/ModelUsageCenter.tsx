import { useState } from "react";
import { Bar, Empty, ErrorState, Loading, PageHeader, Panel, Stat } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useInvalidatingMutation, useUsage } from "../lib/queries";
import { fmtCost, fmtMs, fmtNum, fmtTime } from "../lib/tokens";

function ModelTester({ defaultModel }: { defaultModel: string }) {
  const { can } = useAuth();
  const [model, setModel] = useState(defaultModel);
  const test = useInvalidatingMutation((m: string) => api<any>("/system/test-model", { json: { model: m } }), [["usage"]]);
  const apply = useInvalidatingMutation((m: string) => api<any>("/system/apply-model", { json: { model: m } }), ALL_DATA_KEYS);
  if (!can("manage_agents")) return null;
  const r = test.data;
  return (
    <Panel title="Test a model" index="T" className="mb-5">
      <p className="mb-3 text-sm text-silver">Sends one tiny request through the server to OpenRouter and checks that the model returns valid JSON. Use an OpenRouter model id, e.g. <span className="num">openai/gpt-4o-mini</span>.</p>
      <div className="flex flex-wrap gap-2">
        <input className="field max-w-md" aria-label="Model id" value={model} onChange={(e) => setModel(e.target.value.trim())} />
        <button className="btn" disabled={test.isPending || model.length < 3} onClick={() => test.mutate(model)}>{test.isPending ? "Testing…" : "Test connection"}</button>
        {r?.ok && r.json_valid && <button className="btn btn-ghost" disabled={apply.isPending} onClick={() => apply.mutate(model)}>Use for all agents</button>}
      </div>
      {test.isError && <p role="alert" className="mt-3 text-sm text-crit">{(test.error as ApiError).message}</p>}
      {r && (r.ok ? (
        <p role="status" className={`mt-3 text-sm ${r.json_valid ? "text-ok" : "text-amber"}`}>
          {r.json_valid ? "Works" : "Reachable, but the reply was not valid JSON — pick a stronger model"} · {r.model} · {fmtMs(r.latency_ms)} · {r.tokens} tokens
        </p>) : <p role="alert" className="mt-3 text-sm text-crit">Failed ({r.error_kind}): {r.error_message}</p>)}
      {apply.isSuccess && <p className="mt-2 text-sm text-ok">All {apply.data.updated} agents now use {apply.data.model}.</p>}
    </Panel>
  );
}

export default function ModelUsageCenter() {
  const u = useUsage();
  if (u.isLoading) return <Loading />;
  if (u.isError) return <ErrorState error={u.error} retry={() => u.refetch()} />;
  const d = u.data, t = d.totals;
  const maxTok = Math.max(1, ...Object.values<any>(d.by_agent).map((a) => a.tokens));
  const series: { hour: string; tokens: number }[] = d.timeseries;
  const maxSeries = Math.max(1, ...series.map((s) => s.tokens));
  return (
    <div>
      <PageHeader eyebrow="Model & Usage Center" title="Model Usage" subtitle="Every OpenRouter request is recorded: tokens, latency, retries and errors. Cost appears only when the provider reports it." />
      <div className={`mb-5 border p-3 text-sm ${d.provider.configured ? "border-ok/40 text-ok" : "border-amber/40 text-amber"}`} role="status">
        {d.provider.configured ? `OpenRouter configured (key present on server) · default model ${d.provider.default_model}` : "OpenRouter is NOT configured. Agents run in deterministic mode with no model output. Set OPENROUTER_API_KEY on the server."}
      </div>
      <ModelTester defaultModel={d.provider.default_model} />
      <div className="mb-5 grid grid-cols-2 gap-5 sm:grid-cols-4">
        <Panel><Stat label="Requests (7d)" value={fmtNum(t.requests)} /></Panel><Panel><Stat label="Failures" value={t.failures} tone={t.failures ? "#FF5A52" : undefined} /></Panel>
        <Panel><Stat label="Tokens" value={fmtNum(t.tokens)} /></Panel><Panel><Stat label="Cost" value={fmtCost(t.cost_usd)} sub={t.cost_usd == null ? "not reported" : undefined} /></Panel></div>
      {t.requests === 0 ? <Empty title="No model requests recorded" hint="Usage appears after an agent runs with OpenRouter configured." /> : <div className="space-y-5">
        <div className="grid gap-5 lg:grid-cols-2">
          <Panel title="By agent" index="A"><div className="space-y-3">{Object.entries<any>(d.by_agent).map(([k, v]) => <div key={k}><div className="mb-1 flex justify-between text-sm"><span className="num uppercase">{k}</span><span className="num text-xs text-silver">{fmtNum(v.tokens)} tok · {v.requests} req · {fmtMs(v.avg_latency_ms)} · {fmtCost(v.cost_usd)}{v.failures ? ` · ${v.failures} failed` : ""}</span></div><Bar value={v.tokens} max={maxTok} /></div>)}</div></Panel>
          <Panel title="By model" index="B" pad={false}><table className="w-full"><thead><tr><th className="th">Model</th><th className="th">Req</th><th className="th">Tokens</th><th className="th">Latency</th><th className="th">Cost</th></tr></thead><tbody>{Object.entries<any>(d.by_model).map(([k, v]) => <tr key={k}><td className="td num text-xs">{k}</td><td className="td num">{v.requests}</td><td className="td num">{fmtNum(v.tokens)}</td><td className="td num">{fmtMs(v.avg_latency_ms)}</td><td className="td num">{fmtCost(v.cost_usd)}</td></tr>)}</tbody></table></Panel></div>
        {series.length > 0 && <Panel title="Tokens per hour" index="C"><div className="flex h-28 items-end gap-1" role="img" aria-label="Tokens per hour">{series.map((s) => <div key={s.hour} title={`${s.hour}: ${s.tokens} tokens`} className="min-w-[3px] flex-1 bg-accent/70" style={{ height: `${Math.max(3, (s.tokens / maxSeries) * 100)}%` }} />)}</div></Panel>}
        {Object.keys(d.errors).length > 0 && <Panel title="Error taxonomy" index="D"><ul className="num text-sm">{Object.entries<number>(d.errors).map(([k, v]) => <li key={k} className="flex justify-between"><span className="text-crit">{k}</span><span>{v}</span></li>)}</ul></Panel>}
        <Panel title="Recent requests" index="E" pad={false}><div className="max-h-[380px] overflow-auto"><table className="w-full"><thead><tr><th className="th">Time</th><th className="th">Agent</th><th className="th">Model</th><th className="th">Tokens</th><th className="th">Latency</th><th className="th">Tries</th><th className="th">Result</th></tr></thead>
          <tbody>{d.recent.map((r: any) => <tr key={r.id}><td className="td num text-[11px]">{fmtTime(r.time)}</td><td className="td num text-xs uppercase">{r.agent}</td><td className="td num text-[11px]">{r.model}</td><td className="td num text-xs">{r.prompt_tokens + r.completion_tokens}</td><td className="td num text-xs">{fmtMs(r.latency_ms)}</td><td className="td num text-xs">{r.attempts}</td><td className={`td num text-xs ${r.success ? "text-ok" : "text-crit"}`} title={r.error_message ?? ""}>{r.success ? "ok" : r.error_kind}</td></tr>)}</tbody></table></div></Panel>
      </div>}
    </div>
  );
}
