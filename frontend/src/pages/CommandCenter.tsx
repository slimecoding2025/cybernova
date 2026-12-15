import { Link } from "react-router-dom";
import CoreStage from "../components/CoreStage";
import WorkflowLauncher from "../components/WorkflowLauncher";
import { Bar, Empty, ErrorState, Loading, PageHeader, Panel, SevTag, SourceTag, Stat } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useAgents, useInvalidatingMutation, useOverview } from "../lib/queries";
import { SEV_COLOR, SEV_ORDER, ago, fmtCost, fmtNum } from "../lib/tokens";

export default function CommandCenter() {
  const ov = useOverview();
  const agents = useAgents();
  const { can } = useAuth();
  const cancel = useInvalidatingMutation((id: string) => api(`/workflows/${id}/cancel`, { method: "POST" }), ALL_DATA_KEYS);
  const seed = useInvalidatingMutation(() => api("/system/demo-data", { method: "POST" }), ALL_DATA_KEYS);
  if (ov.isLoading || agents.isLoading) return <Loading label="Establishing grid" />;
  if (ov.isError) return <ErrorState error={ov.error} retry={() => ov.refetch()} />;
  if (agents.isError) return <ErrorState error={agents.error} retry={() => agents.refetch()} />;
  const o = ov.data!;
  const totalV = Object.values(o.vulnerabilities).reduce((a, b) => a + b, 0);
  const empty = o.assets.total === 0 && totalV === 0 && o.alerts.open === 0;
  return (
    <div>
      <PageHeader eyebrow="Command Center" title="Security overview" subtitle="Eight specialised agents coordinated by COMMANDER. All analysis is limited to registered, authorised environments."
        actions={<>{o.running_workflows > 0 && <span className="label self-center text-accent">{o.running_workflows} workflow running</span>}</>} />
      {empty && (
        <div className="mb-5"><Empty title="No security data yet" hint={<>Register an environment and upload an inventory or scanner report in the <Link to="/observatory" className="text-accent underline">Cloud Observatory</Link>. To explore the interface first, load clearly-labelled demonstration data.</>}
          action={can("manage_users") ? <button className="btn btn-clay" onClick={() => seed.mutate(undefined)} disabled={seed.isPending}>Load demonstration data</button> : undefined} /></div>
      )}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.55fr)_minmax(340px,1fr)]">
        <Panel title="Agent Core" index="A" pad={false} right={<span className="label">click a node to inspect</span>}><CoreStage agents={agents.data!} /></Panel>
        <div className="space-y-5">
          <Panel title="Dispatch" index="B"><WorkflowLauncher /></Panel>
          <Panel title="Security Overview" index="C">
            <div className="grid grid-cols-2 gap-5">
              <Stat label="Critical vulns" value={o.vulnerabilities.critical ?? 0} tone={o.vulnerabilities.critical ? SEV_COLOR.critical : undefined} sub={`${totalV} open total`} />
              <Stat label="Open alerts" value={o.alerts.open} tone={o.alerts.open ? SEV_COLOR.high : undefined} sub={`${o.alerts.by_severity.critical ?? 0} critical`} />
              <Stat label="Compliance" value={o.compliance.score == null ? "—" : `${o.compliance.score}%`} sub={`${o.compliance.failed} failed controls`} />
              <Stat label="Exposed assets" value={o.assets.exposed} sub={`of ${o.assets.total}${o.assets.quarantined ? ` · ${o.assets.quarantined} quarantined` : ""}`} />
            </div>
            <div className="mt-5 flex h-2 gap-px" aria-label="Open vulnerabilities by severity">
              {SEV_ORDER.slice(0, 4).map((s) => <div key={s} title={`${s}: ${o.vulnerabilities[s] ?? 0}`} style={{ flex: o.vulnerabilities[s] ?? 0, background: SEV_COLOR[s] }} />)}
              {totalV === 0 && <div className="flex-1 bg-white/5" />}
            </div>
          </Panel>
        </div>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-2 xl:grid-cols-3">
        <Panel title="Critical Findings" index="D" right={<Link to="/vulnerabilities" className="label hover:text-accent">all →</Link>}>
          {o.top_vulnerabilities.length === 0 ? <Empty title="No open vulnerabilities" hint="Upload Trivy or OSV-Scanner JSON to populate." /> : (
            <ul className="space-y-3">{o.top_vulnerabilities.map((v) => (
              <li key={v.id}>
                <div className="flex items-center justify-between gap-2"><span className="num text-sm text-bone">{v.cve_id}</span><span className="flex items-center gap-2"><SevTag severity={v.severity} /><SourceTag source={v.source} /></span></div>
                <div className="mt-0.5 truncate text-xs text-silver">{v.package} {v.installed_version} · {v.asset ?? v.target}</div>
                <div className="mt-1.5 flex items-center gap-2"><Bar value={v.priority_score} max={100} color={SEV_COLOR[v.severity]} /><span className="num text-[11px] text-silver">{v.priority_score}</span></div>
              </li>))}</ul>)}
        </Panel>
        <Panel title="Recent Incidents & Alerts" index="E" right={<Link to="/threats" className="label hover:text-accent">all →</Link>}>
          {o.recent_alerts.length === 0 && o.recent_incidents.length === 0 ? <Empty title="No active alerts" hint="PHANTOM raises alerts from uploaded log events." /> : (
            <ul className="space-y-3">
              {o.recent_incidents.slice(0, 2).map((i) => <li key={i.id}><Link to={`/investigations?incident=${i.id}`} className="block hover:text-accent"><div className="flex items-center justify-between gap-2"><span className="truncate text-sm">{i.title}</span><SevTag severity={i.severity} /></div><div className="label mt-0.5">incident · {i.status} · {i.alert_count} alerts <SourceTag source={i.source} /></div></Link></li>)}
              {o.recent_alerts.map((a) => <li key={a.id}><div className="flex items-center justify-between gap-2"><span className="truncate text-sm">{a.title}</span><SevTag severity={a.severity} /></div><div className="label mt-0.5">{a.rule} · {ago(a.last_seen)} <SourceTag source={a.source} /></div></li>)}
            </ul>)}
        </Panel>
        <Panel title="Infrastructure Status" index="F" right={<Link to="/observatory" className="label hover:text-accent">observatory →</Link>}>
          <div className="grid grid-cols-3 gap-4"><Stat label="Environments" value={o.environments} /><Stat label="Assets" value={o.assets.total} /><Stat label="Exposed" value={o.assets.exposed} tone={o.assets.exposed ? SEV_COLOR.high : undefined} /></div>
          <div className="mt-5 border-t border-line pt-4">
            <div className="label mb-2">Model gateway · last 24h</div>
            <div className="grid grid-cols-3 gap-4"><Stat label="Requests" value={o.model_usage_24h.requests} /><Stat label="Tokens" value={fmtNum(o.model_usage_24h.tokens)} /><Stat label="Cost" value={fmtCost(o.model_usage_24h.cost_usd)} /></div>
            <div className="mt-2 text-xs text-silver">{o.model_usage_24h.requests - o.model_usage_24h.successes} failed request(s)</div>
          </div>
          <div className="mt-4 border-t border-line pt-3 text-xs text-silver">{o.pending_approvals > 0 ? <Link to="/response" className="text-clay">{o.pending_approvals} remediation proposal(s) awaiting approval →</Link> : "No proposals awaiting approval"}</div>
        </Panel>
      </div>

      <Panel className="mt-5" title="Recent Investigations & Workflows" index="G">
        {o.recent_workflows.length === 0 ? <Empty title="No workflows executed" hint="Dispatch a task to COMMANDER above." /> : (
          <table className="w-full"><thead><tr><th className="th">Task</th><th className="th">Type</th><th className="th">Status</th><th className="th">Started</th><th className="th" /></tr></thead>
            <tbody>{o.recent_workflows.map((w) => (
              <tr key={w.id}><td className="td max-w-[420px] truncate">{w.task}</td><td className="td num text-xs text-silver">{w.task_type}</td>
                <td className="td"><span className={`num text-xs uppercase ${w.status === "running" ? "text-accent" : w.status.startsWith("completed") ? "text-ok" : w.status === "failed" || w.status === "timed_out" ? "text-crit" : "text-silver"}`}>{w.status.replace("_", " ")}</span></td>
                <td className="td num text-xs text-silver">{ago(w.created_at)}</td>
                <td className="td text-right">{w.status === "running" ? <button className="btn btn-danger py-1" onClick={() => cancel.mutate(w.id)}>Cancel</button> : <Link to={`/investigations?workflow=${w.id}`} className="label hover:text-accent">report →</Link>}</td></tr>))}</tbody></table>)}
      </Panel>
    </div>
  );
}
