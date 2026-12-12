import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Empty, ErrorState, Loading, PageHeader, Panel, SevTag, SourceTag, Tabs } from "../components/ui";
import WorkflowLauncher from "../components/WorkflowLauncher";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useIncident, useIncidents, useInvalidatingMutation, useWorkflow, useWorkflows } from "../lib/queries";
import { ago, fmtTime } from "../lib/tokens";

function Report({ id }: { id: string }) {
  const w = useWorkflow(id);
  const cancel = useInvalidatingMutation(() => api(`/workflows/${id}/cancel`, { method: "POST" }), [["workflow", id], ...ALL_DATA_KEYS]);
  if (w.isLoading) return <Loading />;
  if (w.isError) return <ErrorState error={w.error} />;
  const wf = w.data!, r = wf.report;
  return (
    <div className="space-y-5">
      <Panel title={wf.task} index={wf.task_type} right={<span className="num text-xs uppercase">{wf.status}{wf.dry_run && " · dry run"}</span>}>
        <div className="flex flex-wrap gap-2">{wf.steps.map((s) => <span key={s.key} className="num border border-line px-2 py-1 text-[11px]" title={s.purpose}><span className={s.status === "completed" ? "text-ok" : s.status === "failed" ? "text-crit" : s.status === "running" ? "text-cyan" : "text-silver"}>●</span> {s.key} · {s.status}</span>)}</div>
        {["pending", "running"].includes(wf.status) && <button className="btn btn-danger mt-3" onClick={() => cancel.mutate(undefined as never)}>Cancel workflow</button>}
        {wf.error && <p role="alert" className="mt-3 text-sm text-crit">{wf.error}</p>}
      </Panel>
      {r && <>
        {r.data_notice && <p className="border border-violet/40 bg-violet/5 p-3 text-sm text-violet">{r.data_notice}</p>}
        <Panel title="Executive summary" index="COMMANDER" right={<span className="flex gap-2"><SevTag severity={r.overall_risk} /><span className="label">{r.executive_summary_source}</span></span>}>
          <p className="text-sm leading-relaxed">{r.executive_summary}</p>
          {!!r.key_risks?.length && <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-silver">{r.key_risks.map((k: string, i: number) => <li key={i}>{k}</li>)}</ul>}
          {!!r.next_steps?.length && <><div className="label mt-4">Next steps</div><ul className="mt-1 list-disc space-y-1 pl-5 text-sm">{r.next_steps.map((k: string, i: number) => <li key={i}>{k}</li>)}</ul></>}
        </Panel>
        {!!r.contradictions?.length && <Panel title="Contradictions detected" index="!"><ul className="space-y-2 text-sm">{r.contradictions.map((c: any, i: number) => <li key={i}>{typeof c === "string" ? c : c.description ?? JSON.stringify(c)}</li>)}</ul></Panel>}
        <Panel title="Agent results" index="A" pad={false}><table className="w-full"><thead><tr><th className="th">Agent</th><th className="th">Status</th><th className="th">Findings</th><th className="th">Summary</th></tr></thead>
          <tbody>{r.agents.map((a: any) => <tr key={a.agent}><td className="td num uppercase">{a.agent}</td><td className="td num text-xs uppercase">{a.status}</td><td className="td num">{a.findings}</td><td className="td text-sm text-silver">{a.summary}{a.warnings?.map((x: string) => <div key={x} className="text-amber text-xs">⚠ {x}</div>)}</td></tr>)}</tbody></table></Panel>
        <Panel title={`Findings (${r.finding_count})`} index="B" pad={false}><ul>{r.findings.map((f: any, i: number) => <li key={i} className="flex gap-3 border-b border-line px-4 py-2.5 last:border-0"><SevTag severity={f.severity} /><div className="flex-1 text-sm">{f.title}<div className="text-xs text-silver">{f.description}</div></div><span className="num text-[10px] uppercase text-silver">{f.agent} · {Math.round((f.confidence ?? 0) * 100)}%</span></li>)}</ul></Panel>
        <p className="num text-[11px] text-silver">tokens {r.usage?.tokens ?? 0} · elapsed {r.elapsed_s}s · provenance {r.provenance}</p>
        {!!r.proposal_ids?.length && <Link className="btn inline-flex" to="/response">Review {r.proposal_ids.length} proposed action(s) in Response Center</Link>}
      </>}
    </div>
  );
}

function IncidentView({ id }: { id: string }) {
  const { can } = useAuth();
  const i = useIncident(id);
  const set = useInvalidatingMutation((status: string) => api(`/incidents/${id}`, { method: "PATCH", json: { status } }), [["incident", id], ["incidents"]]);
  if (i.isLoading) return <Loading />;
  if (i.isError) return <ErrorState error={i.error} />;
  const d = i.data!;
  return (
    <div className="space-y-5">
      <Panel title={d.title} index="INCIDENT" right={<span className="flex gap-2"><SevTag severity={d.severity} /><SourceTag source={d.source} /></span>}>
        <p className="text-sm text-silver">{d.summary}</p><div className="label mt-2">Status: {d.status}</div>
        {can("manage_assets") && <div className="mt-3 flex flex-wrap gap-2">{["investigating", "contained", "closed"].map((s) => <button key={s} className="btn btn-ghost" disabled={d.status === s || set.isPending} onClick={() => set.mutate(s)}>Mark {s}</button>)}</div>}
        {set.isError && <p role="alert" className="mt-2 text-sm text-crit">{(set.error as ApiError).message}</p>}
      </Panel>
      <Panel title="Hypotheses" index="A">{d.hypotheses?.length ? <ul className="space-y-3">{d.hypotheses.map((h: any, k: number) => <li key={k} className="text-sm"><div className="flex justify-between gap-3"><span>{h.hypothesis}</span><span className="num text-xs text-cyan">{Math.round((h.confidence ?? 0) * 100)}%</span></div><div className="text-xs text-silver">{h.reasoning}</div></li>)}</ul> : <span className="text-sm text-silver">No hypotheses recorded.</span>}</Panel>
      <Panel title={`Timeline (${d.timeline?.length ?? 0})`} index="B" pad={false}><div className="max-h-[420px] overflow-auto"><ol>{d.timeline?.map((e: any, k: number) => <li key={k} className={`grid grid-cols-[84px_1fr] gap-3 border-b border-line px-4 py-2 text-xs ${e.related ? "bg-cyan/5" : ""}`}><span className="num text-silver">{e.time?.slice(11, 19)}</span><span className="num">{e.event_type} · {e.actor || "—"} · {e.src_ip} · <span className={e.outcome === "failure" ? "text-crit" : e.outcome === "success" ? "text-ok" : ""}>{e.outcome}</span></span></li>)}</ol></div></Panel>
    </div>
  );
}

export default function InvestigationLab() {
  const [params, setParams] = useSearchParams();
  const incs = useIncidents();
  const wfs = useWorkflows();
  const [tab, setTab] = useState<"incidents" | "workflows">(params.get("workflow") ? "workflows" : "incidents");
  const incId = params.get("incident"), wfId = params.get("workflow");
  const select = (k: "incident" | "workflow", v: string) => setParams(k === "incident" ? { incident: v } : { workflow: v });
  const list = tab === "incidents" ? incs : wfs;
  return (
    <div>
      <PageHeader eyebrow="§07 / Investigation Lab" title="Investigation Lab" subtitle="SHERLOCK timelines and evidence-backed hypotheses, plus full COMMANDER workflow reports." actions={<WorkflowLauncher />} />
      <div className="grid gap-5 lg:grid-cols-[320px_1fr]">
        <div><Tabs<"incidents" | "workflows"> value={tab} onChange={setTab} tabs={[{ id: "incidents", label: "Incidents", count: incs.data?.length }, { id: "workflows", label: "Workflows", count: wfs.data?.length }]} />
          <div className="mt-3 space-y-2">
            {list.isLoading ? <Loading /> : list.isError ? <ErrorState error={list.error} retry={() => list.refetch()} /> : !list.data?.length ? <Empty title={tab === "incidents" ? "No incidents" : "No workflows yet"} hint={tab === "incidents" ? "Incidents are created when SHERLOCK correlates alerts." : "Launch a workflow above."} /> :
              tab === "incidents" ? incs.data!.map((x) => <button key={x.id} onClick={() => select("incident", x.id)} className={`hud w-full p-3 text-left ${incId === x.id ? "ring-1 ring-cyan" : ""}`}><div className="flex justify-between"><SevTag severity={x.severity} /><span className="num text-[10px] text-silver">{ago(x.created_at)}</span></div><div className="mt-2 text-sm">{x.title}</div></button>)
                : wfs.data!.map((x) => <button key={x.id} onClick={() => select("workflow", x.id)} className={`hud w-full p-3 text-left ${wfId === x.id ? "ring-1 ring-cyan" : ""}`}><div className="flex justify-between"><span className="num text-[10px] uppercase">{x.status}</span><span className="num text-[10px] text-silver">{fmtTime(x.created_at)}</span></div><div className="mt-2 line-clamp-2 text-sm">{x.task}</div></button>)}
          </div></div>
        <div>{tab === "incidents" ? (incId ? <IncidentView id={incId} /> : <Empty title="Select an incident" />) : wfId ? <Report id={wfId} /> : <Empty title="Select a workflow" />}</div>
      </div>
    </div>
  );
}
