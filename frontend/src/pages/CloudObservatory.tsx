import { Upload } from "lucide-react";
import { useRef, useState } from "react";
import Topology from "../components/Topology";
import { Drawer, Empty, ErrorState, Json, Loading, PageHeader, Panel, SevTag, SourceTag, Stat, Tabs } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useAsset, useAssets, useEnvironments, useInvalidatingMutation, useProviders } from "../lib/queries";

type Tab = "topology" | "inventory" | "environments" | "providers";

function UploadBox({ envId }: { envId: string }) {
  const ref = useRef<HTMLInputElement>(null);
  const [kind, setKind] = useState("inventory");
  const m = useInvalidatingMutation(async (file: File) => {
    const form = new FormData(); form.append("file", file);
    const path = kind === "inventory" ? `/environments/${envId}/inventory` : kind === "events" ? `/environments/${envId}/events` : `/environments/${envId}/scans?scanner=${kind}`;
    return api<any>(path, { form });
  }, ALL_DATA_KEYS);
  return (
    <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line pt-3">
      <select className="field w-auto py-1.5" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Upload type">
        <option value="inventory">Inventory JSON</option><option value="trivy">Trivy JSON</option><option value="checkov">Checkov JSON</option><option value="semgrep">Semgrep JSON</option><option value="osv">OSV-Scanner JSON</option><option value="events">Log events (JSON / JSONL)</option>
      </select>
      <input ref={ref} type="file" accept=".json,.jsonl,application/json" className="hidden" aria-label="Choose file" onChange={(e) => { const f = e.target.files?.[0]; if (f) m.mutate(f); e.target.value = ""; }} />
      <button className="btn" onClick={() => ref.current?.click()} disabled={m.isPending}><Upload className="h-3.5 w-3.5" />{m.isPending ? "Parsing" : "Upload"}</button>
      {m.isError && <span role="alert" className="text-xs text-crit">{(m.error as ApiError).message}</span>}
      {m.isSuccess && <span className="num text-xs text-ok">{JSON.stringify(m.data)}</span>}
    </div>
  );
}

function RegisterForm() {
  const [f, setF] = useState({ name: "", provider: "aws", account_ref: "", description: "" });
  const m = useInvalidatingMutation((v: typeof f) => api("/environments", { json: v }), ALL_DATA_KEYS);
  return (
    <form className="grid gap-3 sm:grid-cols-4" onSubmit={(e) => { e.preventDefault(); m.mutate(f, { onSuccess: () => setF({ ...f, name: "", account_ref: "", description: "" }) }); }} aria-label="Register environment">
      <label><span className="label">Name</span><input className="field mt-1.5" required minLength={2} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
      <label><span className="label">Provider</span><select className="field mt-1.5" value={f.provider} onChange={(e) => setF({ ...f, provider: e.target.value })}>{["aws", "azure", "gcp", "docker", "kubernetes", "linux", "other"].map((p) => <option key={p}>{p}</option>)}</select></label>
      <label><span className="label">Account / reference</span><input className="field mt-1.5" value={f.account_ref} onChange={(e) => setF({ ...f, account_ref: e.target.value })} /></label>
      <div className="flex items-end"><button className="btn w-full justify-center" disabled={m.isPending}>Register & authorise</button></div>
      {m.isError && <p role="alert" className="text-sm text-crit sm:col-span-4">{(m.error as ApiError).message}</p>}
      <p className="text-xs text-silver sm:col-span-4">Registering an environment is your attestation that you are authorised to analyse it. Agents never touch anything outside registered environments.</p>
    </form>
  );
}

export default function CloudObservatory() {
  const { can } = useAuth();
  const envs = useEnvironments();
  const assets = useAssets();
  const providers = useProviders();
  const [tab, setTab] = useState<Tab>("topology");
  const [sel, setSel] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const detail = useAsset(sel);
  const deauth = useInvalidatingMutation((id: string) => api(`/environments/${id}`, { method: "DELETE" }), ALL_DATA_KEYS);
  if (envs.isLoading || assets.isLoading) return <Loading />;
  if (envs.isError) return <ErrorState error={envs.error} retry={() => envs.refetch()} />;
  if (assets.isError) return <ErrorState error={assets.error} retry={() => assets.refetch()} />;
  const list = (assets.data ?? []).filter((a) => !filter || a.name.includes(filter) || a.asset_type.includes(filter));
  const exposed = (assets.data ?? []).filter((a) => a.exposure === "public");
  return (
    <div>
      <PageHeader eyebrow="§03 / Cloud Observatory" title="Infrastructure Observatory" subtitle="Registered environments, inventory, relationships and exposure." />
      <div className="mb-5 grid grid-cols-2 gap-5 sm:grid-cols-4">
        <Panel><Stat label="Environments" value={envs.data!.filter((e) => e.authorized).length} /></Panel>
        <Panel><Stat label="Assets" value={assets.data!.length} /></Panel>
        <Panel><Stat label="Publicly exposed" value={exposed.length} tone={exposed.length ? "#FFB84D" : undefined} /></Panel>
        <Panel><Stat label="Quarantined" value={assets.data!.filter((a) => a.quarantined).length} tone="#FF4560" /></Panel>
      </div>
      <Tabs<Tab> value={tab} onChange={setTab} tabs={[{ id: "topology", label: "Topology" }, { id: "inventory", label: "Inventory", count: assets.data!.length }, { id: "environments", label: "Environments", count: envs.data!.length }, { id: "providers", label: "Providers" }]} />
      <div className="mt-5">
        {tab === "topology" && (assets.data!.length === 0 ? <Empty title="No assets registered" hint="Register an environment and upload an inventory JSON under Environments." /> :
          <Panel title="Asset relationships" index="A" right={<span className="label">hover to trace · click for detail</span>}><Topology assets={assets.data!} onSelect={setSel} selected={sel} />
            <div className="label mt-3 flex gap-5"><span><span className="mr-1.5 inline-block h-2 w-2 rounded-full bg-amber" />public</span><span><span className="mr-1.5 inline-block h-2 w-2 bg-crit" />quarantined</span></div></Panel>)}
        {tab === "inventory" && (
          <Panel title="Inventory" index="B" right={<input className="field w-48 py-1" placeholder="filter name/type" aria-label="Filter inventory" value={filter} onChange={(e) => setFilter(e.target.value)} />} pad={false}>
            {list.length === 0 ? <div className="p-4"><Empty title="No matching assets" /></div> : (
              <div className="overflow-x-auto"><table className="w-full"><thead><tr><th className="th">Asset</th><th className="th">Type</th><th className="th">Exposure</th><th className="th">Criticality</th><th className="th">Region</th><th className="th">Source</th></tr></thead>
                <tbody>{list.map((a) => <tr key={a.id} onClick={() => setSel(a.id)} tabIndex={0} onKeyDown={(k) => k.key === "Enter" && setSel(a.id)} className="cursor-pointer hover:bg-white/[0.03]">
                  <td className="td num">{a.name}{a.quarantined && <span className="ml-2 text-[10px] text-crit">QUARANTINED</span>}</td><td className="td text-xs text-silver">{a.asset_type}</td>
                  <td className="td"><span className={`num text-xs uppercase ${a.exposure === "public" ? "text-amber" : "text-silver"}`}>{a.exposure}</span></td><td className="td"><SevTag severity={a.criticality} /></td><td className="td num text-xs text-silver">{a.region}</td><td className="td"><SourceTag source={a.source} /></td></tr>)}</tbody></table></div>)}
          </Panel>)}
        {tab === "environments" && (
          <div className="space-y-5">
            {can("manage_assets") && <Panel title="Register environment" index="A"><RegisterForm /></Panel>}
            {envs.data!.length === 0 ? <Empty title="No environments" hint="Register your first authorised environment above." /> : envs.data!.map((e) => (
              <Panel key={e.id} title={e.name} index={e.provider.toUpperCase()} right={<span className="flex items-center gap-2"><SourceTag source={e.source} />{!e.authorized && <span className="label text-crit">deauthorised</span>}</span>}>
                <p className="text-sm text-silver">{e.description || e.account_ref || "No description"}</p>
                <div className="mt-4 grid grid-cols-3 gap-4 sm:grid-cols-5">{Object.entries(e.counts).map(([k, v]) => <Stat key={k} label={k} value={v} />)}</div>
                {can("manage_assets") && e.authorized && <><UploadBox envId={e.id} /><button className="btn btn-danger mt-3" onClick={() => confirm(`Deauthorise ${e.name}? Agents will stop analysing it.`) && deauth.mutate(e.id)}>Deauthorise</button></>}
              </Panel>))}
          </div>)}
        {tab === "providers" && (
          providers.isLoading ? <Loading /> : providers.isError ? <ErrorState error={providers.error} /> : (
            <Panel title="Cloud provider adapters" index="A" pad={false}><table className="w-full"><thead><tr><th className="th">Provider</th><th className="th">Status</th><th className="th">Requires</th><th className="th">Note</th></tr></thead>
              <tbody>{providers.data!.map((p) => <tr key={p.key}><td className="td">{p.label}</td><td className="td"><span className={`num text-xs uppercase ${p.functional ? "text-ok" : "text-silver"}`}>{p.functional ? "functional" : p.configured ? "credentials found · not enabled" : "not configured"}</span></td><td className="td num text-[11px] text-silver">{p.requires.join(", ") || "—"}</td><td className="td text-xs text-silver">{p.note}</td></tr>)}</tbody></table></Panel>))}
      </div>
      <Drawer open={!!sel} onClose={() => setSel(null)} title="Asset detail">
        {detail.isLoading ? <Loading /> : detail.isError ? <ErrorState error={detail.error} /> : detail.data && (
          <div className="space-y-5">
            <div><div className="font-display text-xl">{detail.data.name}</div><div className="label mt-1">{detail.data.asset_type} · {detail.data.region} · {detail.data.exposure}</div></div>
            <div><div className="label mb-2">Configuration</div><Json data={detail.data.configuration} max={220} /></div>
            <div><div className="label mb-2">Relationships</div>{detail.data.relationships.length ? <ul className="num text-xs">{detail.data.relationships.map((r, i) => <li key={i}>{r.type} → {r.target}</li>)}</ul> : <span className="text-sm text-silver">None recorded</span>}</div>
            <div><div className="label mb-2">Vulnerabilities ({detail.data.vulnerabilities?.length ?? 0})</div><ul className="space-y-1">{detail.data.vulnerabilities?.map((v: any) => <li key={v.id} className="flex justify-between text-sm"><span className="num">{v.cve_id} <span className="text-silver">{v.package}</span></span><SevTag severity={v.severity} /></li>)}</ul></div>
            <div><div className="label mb-2">Findings ({detail.data.findings?.length ?? 0})</div><ul className="space-y-1">{detail.data.findings?.map((f: any) => <li key={f.id} className="flex justify-between gap-3 text-sm"><span className="truncate">{f.title}</span><span className="flex shrink-0 items-center gap-2"><span className={`num text-[10px] uppercase ${f.status === "failed" ? "text-crit" : "text-ok"}`}>{f.status}</span><SevTag severity={f.severity} /></span></li>)}</ul></div>
          </div>)}
      </Drawer>
    </div>
  );
}
