import { useState } from "react";
import { Bar, Empty, ErrorState, Loading, PageHeader, Panel, Select, SevTag, SourceTag, Stat } from "../components/ui";
import { useComplianceSummary, useFindings } from "../lib/queries";
import { SEV_COLOR } from "../lib/tokens";

export default function ComplianceCenter() {
  const s = useComplianceSummary();
  const [status, setStatus] = useState("failed");
  const f = useFindings({ category: "compliance", status });
  const [open, setOpen] = useState<string | null>(null);
  if (s.isLoading) return <Loading />;
  if (s.isError) return <ErrorState error={s.error} retry={() => s.refetch()} />;
  const d = s.data;
  return (
    <div>
      <PageHeader eyebrow="§06 / Compliance Center" title="Compliance Posture" subtitle="Deterministic checks of asset configuration against 21 CIS-inspired baseline rules. Unknown configuration is reported as 'unknown', never as a pass."
        actions={<Select label="Status" value={status} onChange={setStatus} options={[{ v: "failed", l: "failed" }, { v: "passed", l: "passed" }, { v: "", l: "all" }]} />} />
      <p className="mb-4 border border-line p-3 text-xs text-silver">Rules are CIS-inspired and are not a certified audit. They cover only the configuration data you uploaded.</p>
      <div className="mb-5 grid grid-cols-2 gap-5 sm:grid-cols-4">
        <Panel><Stat label="Score" value={d.score == null ? "n/a" : `${d.score}%`} tone="#30D6A0" sub={d.score == null ? "no checks yet" : undefined} /></Panel>
        <Panel><Stat label="Passed" value={d.passed} tone="#30D6A0" /></Panel><Panel><Stat label="Failed" value={d.failed} tone="#FF4560" /></Panel>
        <Panel><Stat label="Failed critical/high" value={(d.failed_by_severity?.critical ?? 0) + (d.failed_by_severity?.high ?? 0)} tone={SEV_COLOR.high} /></Panel></div>
      {Object.keys(d.by_framework ?? {}).length > 0 && <Panel title="By framework" index="A" className="mb-5"><div className="space-y-3">{Object.entries<any>(d.by_framework).map(([k, v]) => (
        <div key={k}><div className="mb-1 flex justify-between text-sm"><span className="num">{k}</span><span className="num text-xs text-silver">{v.passed} / {v.passed + v.failed} passed</span></div><Bar value={v.passed} max={Math.max(1, v.passed + v.failed)} color="#30D6A0" /></div>))}</div></Panel>}
      {f.isLoading ? <Loading /> : f.isError ? <ErrorState error={f.error} retry={() => f.refetch()} /> : !f.data?.length ? <Empty title="No compliance findings" hint="Run the SENTINEL agent on a registered environment with inventory." /> : (
        <Panel title="Controls" index="B" pad={false}><ul>{f.data.map((x) => (
          <li key={x.id} className="border-b border-line last:border-0"><button className="flex w-full items-center gap-4 px-4 py-3 text-left hover:bg-white/[0.03]" aria-expanded={open === x.id} onClick={() => setOpen(open === x.id ? null : x.id)}>
            <SevTag severity={x.severity} /><span className="flex-1 text-sm">{x.title}<span className="num ml-2 text-xs text-silver">{x.rule_id} · {x.asset}</span></span><span className={`num text-xs uppercase ${x.status === "failed" ? "text-crit" : "text-ok"}`}>{x.status}</span><SourceTag source={x.source} /></button>
            {open === x.id && <div className="space-y-2 bg-white/[0.02] px-4 py-3 text-sm"><div><span className="label">Framework</span> <span className="num">{x.framework}</span></div><div><span className="label">Remediation</span><p className="text-silver">{x.remediation || "No guidance recorded."}</p></div></div>}</li>))}</ul></Panel>)}
    </div>
  );
}
