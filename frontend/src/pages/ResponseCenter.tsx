import { useState } from "react";
import { Drawer, Empty, ErrorState, Json, Loading, PageHeader, Panel, Select, SourceTag } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useInvalidatingMutation, useProposal, useProposals } from "../lib/queries";
import { SEV_COLOR, ago } from "../lib/tokens";

const RISK: Record<string, string> = { low: SEV_COLOR.low, medium: SEV_COLOR.medium, high: SEV_COLOR.high, critical: SEV_COLOR.critical };

function Detail({ id }: { id: string }) {
  const { can } = useAuth();
  const p = useProposal(id);
  const [comment, setComment] = useState("");
  const keys = [...ALL_DATA_KEYS, ["proposal", id]];
  const act = useInvalidatingMutation((a: string) => api(`/response/proposals/${id}/${a}`, { method: "POST", json: { comment } }), keys);
  if (p.isLoading) return <Loading />;
  if (p.isError) return <ErrorState error={p.error} />;
  const d = p.data!;
  const canAct = can("approve_response");
  const st = d.status;
  const btn = (a: string, label: string, enabled: boolean, cls = "btn", why?: string) => (
    <button className={cls} disabled={!enabled || act.isPending} title={!enabled ? why : undefined} onClick={() => act.mutate(a)}>{label}</button>);
  return (
    <div className="space-y-5">
      <div><div className="font-display text-lg">{d.title}</div><div className="mt-2 flex flex-wrap items-center gap-3"><span className="num text-xs uppercase" style={{ color: RISK[d.risk_level] }}>risk {d.risk_level}</span><span className="num text-xs uppercase">{st.replace("_", " ")}</span><SourceTag source={d.source} /><span className="label">{d.execution_mode === "automatic" ? "internal state change" : "manual apply"}</span></div></div>
      <p className="text-sm text-silver">{d.rationale}</p>
      <div><div className="label">Target</div><div className="num text-sm">{d.target_ref}</div></div>
      {d.risk_notes && <p className="border border-amber/40 bg-amber/5 p-3 text-xs text-amber">{d.risk_notes}</p>}
      {d.execution_mode === "manual" && <p className="border border-line p-3 text-xs text-silver">CYBERNOVA cannot and does not change external infrastructure. Approving records your decision; you apply the patch yourself, then mark it as applied.</p>}
      <div><div className="label mb-2">Action arguments</div><Json data={d.action_args} max={160} /></div>
      {d.generated_patch && <div><div className="label mb-2">Generated patch (review before applying)</div><pre className="max-h-64 overflow-auto border border-line bg-black/30 p-3 text-xs">{d.generated_patch}</pre></div>}
      {d.dry_run_result && <div><div className="label mb-2">Dry-run result</div><Json data={d.dry_run_result} max={200} /></div>}
      {d.execution_result && <div><div className="label mb-2">Execution result</div><Json data={d.execution_result} max={200} /></div>}
      {!!d.approvals?.length && <div><div className="label mb-2">Decision history</div><ul className="space-y-1 text-xs">{d.approvals.map((a) => <li key={a.id} className="num">{a.created_at?.slice(0, 19)} · {a.user} · <b className="uppercase">{a.decision}</b>{a.comment && ` — ${a.comment}`}</li>)}</ul></div>}
      {canAct ? (
        <div className="space-y-3 border-t border-line pt-4">
          <label><span className="label">Comment (recorded in audit log)</span><input className="field mt-1.5" maxLength={1000} value={comment} onChange={(e) => setComment(e.target.value)} /></label>
          <div className="flex flex-wrap gap-2">
            {btn("dry-run", "Run dry-run", ["proposed", "dry_run_done"].includes(st), "btn btn-ghost")}
            {btn("approve", "Approve", ["proposed", "dry_run_done"].includes(st) && (!d.consequential || d.has_dry_run), "btn", "A dry-run is required before approving consequential actions")}
            {btn("reject", "Reject", ["proposed", "dry_run_done"].includes(st), "btn btn-danger")}
            {d.execution_mode === "automatic" && btn("execute", "Execute", st === "approved")}
            {d.execution_mode === "manual" && btn("manual-applied", "Mark applied manually", ["approved", "awaiting_manual"].includes(st))}
            {d.reversible && btn("rollback", "Roll back", ["executed"].includes(st), "btn btn-ghost")}
          </div>
          {d.consequential && !d.has_dry_run && st.startsWith("proposed") && <p className="text-xs text-silver">Run a dry-run first — approval is blocked until one exists.</p>}
          {act.isError && <p role="alert" className="text-sm text-crit">{(act.error as ApiError).message}</p>}
        </div>
      ) : <p className="text-xs text-silver">Your role can view but not decide on proposals.</p>}
    </div>
  );
}

export default function ResponseCenter() {
  const [status, setStatus] = useState("");
  const q = useProposals(status || undefined);
  const [sel, setSel] = useState<string | null>(null);
  return (
    <div>
      <PageHeader eyebrow="§08 / Response Center" title="Defensive Response" subtitle="GUARDIAN proposes; humans decide. Nothing runs without explicit approval, and external infrastructure is never modified by this platform."
        actions={<Select label="Status" value={status} onChange={setStatus} options={[{ v: "", l: "All" }, ...["proposed", "dry_run_done", "approved", "executed", "awaiting_manual", "manual_applied", "rejected", "rolled_back"].map((v) => ({ v, l: v.replace("_", " ") }))]} />} />
      {q.isLoading ? <Loading /> : q.isError ? <ErrorState error={q.error} retry={() => q.refetch()} /> : !q.data?.length ? <Empty title="No response proposals" hint="Run the GUARDIAN agent, or a threat-response workflow, to generate proposals." /> : (
        <Panel pad={false}><div className="overflow-x-auto"><table className="w-full"><thead><tr><th className="th">Risk</th><th className="th">Proposal</th><th className="th">Action</th><th className="th">Target</th><th className="th">Status</th><th className="th">Created</th><th className="th">Source</th></tr></thead>
          <tbody>{q.data.map((p) => <tr key={p.id} tabIndex={0} className="cursor-pointer hover:bg-white/[0.03]" onClick={() => setSel(p.id)} onKeyDown={(k) => k.key === "Enter" && setSel(p.id)}>
            <td className="td num text-xs uppercase" style={{ color: RISK[p.risk_level] }}>{p.risk_level}</td><td className="td">{p.title}</td><td className="td num text-xs text-silver">{p.action_type}</td><td className="td num text-xs">{p.target_ref}</td>
            <td className="td num text-xs uppercase">{p.status.replace("_", " ")}</td><td className="td num text-xs text-silver">{ago(p.created_at)}</td><td className="td"><SourceTag source={p.source} /></td></tr>)}</tbody></table></div></Panel>)}
      <Drawer open={!!sel} onClose={() => setSel(null)} title="Response proposal" width="max-w-3xl">{sel && <Detail id={sel} />}</Drawer>
    </div>
  );
}
