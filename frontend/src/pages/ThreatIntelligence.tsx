import { useState } from "react";
import { Link } from "react-router-dom";
import { Drawer, Empty, ErrorState, Json, Loading, PageHeader, Panel, Select, SevTag, SourceTag } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useAlert, useAlerts, useInvalidatingMutation } from "../lib/queries";
import { fmtTime } from "../lib/tokens";

export default function ThreatIntelligence() {
  const { can } = useAuth();
  const [sev, setSev] = useState("");
  const [status, setStatus] = useState("");
  const q = useAlerts({ severity: sev, status });
  const [sel, setSel] = useState<string | null>(null);
  const d = useAlert(sel);
  const set = useInvalidatingMutation((v: { id: string; status: string }) => api(`/alerts/${v.id}`, { method: "PATCH", json: { status: v.status } }), [...ALL_DATA_KEYS, ["alert", sel ?? ""]]);
  return (
    <div>
      <PageHeader eyebrow="§04 / Threat Intelligence" title="Threat Alerts" subtitle="Rule-based detections over uploaded log events, assessed by PHANTOM. Each alert links to its raw evidence."
        actions={<><Select label="Severity" value={sev} onChange={setSev} options={[{ v: "", l: "All" }, ...["critical", "high", "medium", "low"].map((v) => ({ v, l: v }))]} /><Select label="Status" value={status} onChange={setStatus} options={[{ v: "", l: "All" }, ...["new", "investigating", "resolved", "false_positive"].map((v) => ({ v, l: v.replace("_", " ") }))]} /></>} />
      {q.isLoading ? <Loading /> : q.isError ? <ErrorState error={q.error} retry={() => q.refetch()} /> : !q.data?.length ? (
        <Empty title="No alerts" hint="Upload authentication/network log events under Cloud Observatory → Environments, then run the PHANTOM agent or a threat hunt." />
      ) : (
        <Panel pad={false}><div className="overflow-x-auto"><table className="w-full"><thead><tr><th className="th">Severity</th><th className="th">Alert</th><th className="th">Rule</th><th className="th">Confidence</th><th className="th">Status</th><th className="th">Last seen</th><th className="th">Source</th></tr></thead>
          <tbody>{q.data.map((a) => (
            <tr key={a.id} className="cursor-pointer hover:bg-white/[0.03]" tabIndex={0} onClick={() => setSel(a.id)} onKeyDown={(k) => k.key === "Enter" && setSel(a.id)}>
              <td className="td"><SevTag severity={a.severity} /></td><td className="td max-w-[380px]">{a.title}</td><td className="td num text-xs text-silver">{a.rule}</td>
              <td className="td num text-xs">{Math.round(a.confidence * 100)}%</td><td className="td num text-xs uppercase">{a.status.replace("_", " ")}</td><td className="td num text-xs text-silver">{fmtTime(a.last_seen)}</td><td className="td"><SourceTag source={a.source} /></td></tr>))}</tbody></table></div></Panel>)}
      <Drawer open={!!sel} onClose={() => setSel(null)} title="Alert evidence" width="max-w-3xl">
        {d.isLoading ? <Loading /> : d.isError ? <ErrorState error={d.error} /> : d.data && (
          <div className="space-y-5">
            <div className="flex items-start justify-between gap-3"><div><div className="font-display text-lg">{d.data.title}</div><div className="mt-1 flex items-center gap-3"><SevTag severity={d.data.severity} /><SourceTag source={d.data.source} /></div></div></div>
            <p className="text-sm text-silver">{d.data.description}</p>
            {d.data.source === "demo" && <p className="border border-violet/40 bg-violet/5 p-3 text-xs text-violet">Synthetic demonstration alert. It does not represent activity in a real environment.</p>}
            <div className="grid grid-cols-2 gap-4 text-sm"><div><div className="label">Actors</div><div className="num">{(d.data.indicators?.actors ?? []).join(", ") || "—"}</div></div><div><div className="label">Source IPs</div><div className="num">{(d.data.indicators?.src_ips ?? []).join(", ") || "—"}</div></div>
              <div><div className="label">Related assets</div><div className="num">{d.data.related_assets.join(", ") || "—"}</div></div><div><div className="label">Window</div><div className="num text-xs">{fmtTime(d.data.first_seen)} → {fmtTime(d.data.last_seen)}</div></div></div>
            {d.data.incident_id && <Link className="btn inline-flex" to={`/investigations?incident=${d.data.incident_id}`}>Open investigation</Link>}
            {can("manage_assets") && <div className="flex flex-wrap gap-2">{["investigating", "resolved", "false_positive"].map((s) => <button key={s} className="btn btn-ghost" disabled={d.data!.status === s || set.isPending} onClick={() => set.mutate({ id: d.data!.id, status: s })}>Mark {s.replace("_", " ")}</button>)}</div>}
            {set.isError && <p role="alert" className="text-sm text-crit">{(set.error as ApiError).message}</p>}
            <div><div className="label mb-2">Evidence ({d.data.evidence?.length ?? 0} events)</div>
              <div className="max-h-[360px] overflow-auto border border-line"><table className="w-full"><thead><tr><th className="th">Time</th><th className="th">Type</th><th className="th">Actor</th><th className="th">IP</th><th className="th">Outcome</th></tr></thead>
                <tbody>{d.data.evidence?.map((e: any) => <tr key={e.id}><td className="td num text-[11px]">{e.time?.slice(11, 19)}</td><td className="td num text-[11px]">{e.type}</td><td className="td num text-[11px]">{e.actor || "—"}</td><td className="td num text-[11px]">{e.src_ip}</td><td className={`td num text-[11px] ${e.outcome === "failure" ? "text-crit" : e.outcome === "success" ? "text-ok" : ""}`}>{e.outcome}</td></tr>)}</tbody></table></div></div>
            <div><div className="label mb-2">Indicators</div><Json data={d.data.indicators} max={160} /></div>
          </div>)}
      </Drawer>
    </div>
  );
}
