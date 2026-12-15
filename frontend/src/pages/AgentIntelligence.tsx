import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Drawer, Empty, ErrorState, Json, Loading, PageHeader, Panel, Stat, StateGlyph, Tabs } from "../components/ui";
import { api, ApiError, type Agent } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useAgents, useExecution, useExecutions, useInvalidatingMutation } from "../lib/queries";
import { ago, fmtCost, fmtMs, fmtNum } from "../lib/tokens";

type Tab = "profile" | "config" | "history";

function ConfigForm({ agent }: { agent: Agent }) {
  const { can } = useAuth();
  const [f, setF] = useState({ model: agent.config.model, temperature: agent.config.temperature, max_tokens: agent.config.max_tokens, timeout_s: agent.config.timeout_s, enabled: agent.config.enabled, prompt: agent.config.system_prompt_override ?? "" });
  useEffect(() => setF({ model: agent.config.model, temperature: agent.config.temperature, max_tokens: agent.config.max_tokens, timeout_s: agent.config.timeout_s, enabled: agent.config.enabled, prompt: agent.config.system_prompt_override ?? "" }), [agent]);
  const m = useInvalidatingMutation((v: any) => api(`/agents/${agent.key}/config`, { method: "PATCH", json: v }), [["agents"]]);
  const ro = !can("manage_agents");
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate({ model: f.model, temperature: Number(f.temperature), max_tokens: Number(f.max_tokens), timeout_s: Number(f.timeout_s), enabled: f.enabled, system_prompt_override: f.prompt }); }}>
      <label className="block"><span className="label">OpenRouter model ID</span><input className="field mt-1.5" value={f.model} onChange={(e) => setF({ ...f, model: e.target.value })} disabled={ro} pattern="[A-Za-z0-9._:/@+\-]+" minLength={3} required /></label>
      <div className="grid grid-cols-3 gap-3">
        <label><span className="label">Temperature</span><input className="field mt-1.5" type="number" step="0.1" min="0" max="1.5" value={f.temperature} onChange={(e) => setF({ ...f, temperature: +e.target.value })} disabled={ro} /></label>
        <label><span className="label">Max tokens</span><input className="field mt-1.5" type="number" min="128" max="16000" value={f.max_tokens} onChange={(e) => setF({ ...f, max_tokens: +e.target.value })} disabled={ro} /></label>
        <label><span className="label">Timeout (s)</span><input className="field mt-1.5" type="number" min="5" max="300" value={f.timeout_s} onChange={(e) => setF({ ...f, timeout_s: +e.target.value })} disabled={ro} /></label>
      </div>
      <label className="flex items-center gap-2 text-sm"><input type="checkbox" className="accent-accent" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} disabled={ro} /> Agent enabled</label>
      <label className="block"><span className="label">System prompt override (blank = built-in prompt)</span><textarea className="field mt-1.5 h-32" value={f.prompt} onChange={(e) => setF({ ...f, prompt: e.target.value })} disabled={ro} placeholder={agent.config.default_system_prompt} maxLength={8000} /></label>
      <p className="text-xs text-silver">Safety rules, the untrusted-data notice and the output schema are always appended server-side and cannot be removed by an override.</p>
      {m.isError && <p role="alert" className="text-sm text-crit">{(m.error as ApiError).message}</p>}
      {m.isSuccess && <p className="text-sm text-ok">Configuration saved and audited.</p>}
      <button className="btn" disabled={ro || m.isPending}>{ro ? "Requires manage_agents" : "Save configuration"}</button>
    </form>
  );
}

function History({ agent }: { agent: Agent }) {
  const ex = useExecutions(agent.key);
  const [sel, setSel] = useState<string | null>(null);
  const detail = useExecution(sel);
  if (ex.isLoading) return <Loading />;
  if (ex.isError) return <ErrorState error={ex.error} retry={() => ex.refetch()} />;
  if (!ex.data?.length) return <Empty title="No executions yet" hint={`${agent.name} has not run. Launch a workflow from the Command Center.`} />;
  return (<>
    <table className="w-full"><thead><tr><th className="th">Started</th><th className="th">Status</th><th className="th">Model</th><th className="th">Tokens</th><th className="th">Latency</th></tr></thead>
      <tbody>{ex.data.map((e) => (
        <tr key={e.id} className="cursor-pointer hover:bg-white/[0.03]" onClick={() => setSel(e.id)} tabIndex={0} onKeyDown={(k) => k.key === "Enter" && setSel(e.id)}>
          <td className="td num text-xs">{ago(e.started_at)}</td>
          <td className="td"><span className={`num text-xs uppercase ${e.status === "succeeded" ? "text-ok" : e.status === "degraded" ? "text-amber" : e.status === "running" ? "text-accent" : "text-crit"}`}>{e.status}</span></td>
          <td className="td num max-w-[180px] truncate text-xs text-silver">{e.model}</td><td className="td num text-xs">{fmtNum(e.prompt_tokens + e.completion_tokens)}</td><td className="td num text-xs">{fmtMs(e.latency_ms)}</td></tr>))}</tbody></table>
    <Drawer open={!!sel} onClose={() => setSel(null)} title={`${agent.name} · execution`}>
      {detail.isLoading ? <Loading /> : detail.isError ? <ErrorState error={detail.error} /> : detail.data && (
        <div className="space-y-5">
          <div className="grid grid-cols-3 gap-4"><Stat label="Status" value={<span className="text-xl">{detail.data.status}</span>} /><Stat label="Tokens" value={fmtNum(detail.data.prompt_tokens + detail.data.completion_tokens)} /><Stat label="Cost" value={<span className="text-xl">{fmtCost(detail.data.cost_usd)}</span>} /></div>
          {detail.data.error && <p role="alert" className="border border-crit/40 p-3 text-sm text-crit">{detail.data.error}</p>}
          {!!detail.data.output?.warnings?.length && <div className="border border-amber/40 p-3 text-sm text-amber">{detail.data.output.warnings.map((w: string) => <div key={w}>• {w}</div>)}</div>}
          <div><div className="label mb-2">Structured log</div><ul className="num space-y-1 text-[11px]">{detail.data.logs?.map((l: any, i: number) => <li key={i} className={l.level === "error" ? "text-crit" : l.level === "warning" ? "text-amber" : "text-silver"}>{l.ts?.slice(11, 19)} [{l.level}] {l.msg}</li>)}</ul></div>
          <div><div className="label mb-2">Tool calls ({detail.data.tool_calls?.length ?? 0})</div><Json data={detail.data.tool_calls} max={220} /></div>
          <div><div className="label mb-2">Model requests</div><Json data={detail.data.model_requests} max={160} /></div>
          <div><div className="label mb-2">Validated output</div><Json data={detail.data.output} /></div>
        </div>)}
    </Drawer></>);
}

export default function AgentIntelligence() {
  const q = useAgents();
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = useState<Tab>("profile");
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} retry={() => q.refetch()} />;
  const agents = q.data!;
  const sel = agents.find((a) => a.key === params.get("agent")) ?? agents[0];
  return (
    <div>
      <PageHeader eyebrow="Agent Intelligence" title="Specialised Agents" subtitle="Each agent has its own tools, deterministic analysis core, output schema and permissions. None can run shell commands or change infrastructure." />
      <div className="grid gap-5 lg:grid-cols-[280px_minmax(0,1fr)]">
        <ul className="space-y-px" aria-label="Agents">
          {agents.map((a) => (
            <li key={a.key}><button onClick={() => setParams({ agent: a.key })} aria-current={a.key === sel.key} className={`flex w-full items-center gap-3 border border-line px-3.5 py-3 text-left transition-colors ${a.key === sel.key ? "border-accent/50 bg-accent/[0.06]" : "hover:bg-white/[0.03]"}`}>
              <span className="num w-5 text-[11px] text-silver">{String(a.number).padStart(2, "0")}</span>
              <span className="min-w-0 flex-1"><span className="block font-display text-sm tracking-widest">{a.name}</span><span className="label block truncate">{a.role}</span></span>
              <StateGlyph state={a.state} /></button></li>))}
        </ul>
        <Panel title={`${sel.name} — ${sel.role}`} index={String(sel.number).padStart(2, "0")} right={<StateGlyph state={sel.state} showLabel />}>
          <p className="text-sm text-silver">{sel.description}</p>
          <div className="mt-5 grid grid-cols-2 gap-5 sm:grid-cols-4">
            <Stat label="Executions" value={sel.stats.executions} sub={`${sel.stats.failed} failed · ${sel.stats.degraded} degraded`} />
            <Stat label="Avg latency" value={fmtMs(sel.stats.avg_latency_ms)} /><Stat label="Tokens" value={fmtNum(sel.stats.tokens)} /><Stat label="Cost" value={fmtCost(sel.stats.cost_usd)} />
          </div>
          <div className="mt-5"><Tabs<Tab> value={tab} onChange={setTab} tabs={[{ id: "profile", label: "Profile" }, { id: "config", label: "Configuration" }, { id: "history", label: "Execution history", count: sel.stats.executions }]} /></div>
          <div className="mt-5">
            {tab === "profile" && (
              <div className="grid gap-6 md:grid-cols-2">
                <div><div className="label mb-2">Responsibilities</div><ul className="space-y-1.5 text-sm">{sel.responsibilities.map((r) => <li key={r} className="flex gap-2"><span className="text-accent">▸</span>{r}</li>)}</ul></div>
                <div className="space-y-4">
                  <div><div className="label mb-2">Current model</div><div className="num text-sm">{sel.config.model}</div></div>
                  <div><div className="label mb-2">Allowed tools ({sel.tools.length})</div><div className="flex flex-wrap gap-1.5">{sel.tools.length ? sel.tools.map((t) => <span key={t} className="num border border-line px-1.5 py-0.5 text-[11px]">{t}</span>) : <span className="text-sm text-silver">None — COMMANDER consumes agent results only</span>}</div></div>
                  <div><div className="label mb-2">Permissions</div><ul className="space-y-1 text-xs text-silver"><li>Shell execution: <b className="text-ok">denied</b></li><li>Infrastructure changes: <b className="text-ok">denied</b> (proposals need human approval)</li><li>May write: {sel.permissions.writes.join(", ") || "nothing"}</li><li>Reads upstream: {sel.reads_from.join(", ") || "none"}</li></ul></div>
                  {sel.state === "error" && sel.last_error && <p className="text-xs text-crit">Last error: {sel.last_error}</p>}
                </div>
                <div className="md:col-span-2"><div className="label mb-2">Output schema</div><Json data={sel.output_schema?.properties ? Object.keys(sel.output_schema.properties) : sel.output_schema} max={120} /></div>
              </div>)}
            {tab === "config" && <ConfigForm agent={sel} />}
            {tab === "history" && <History agent={sel} />}
          </div>
        </Panel>
      </div>
    </div>
  );
}
