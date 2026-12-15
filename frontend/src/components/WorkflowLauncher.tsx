import { Play } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api, ApiError, type Workflow } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useEnvironments, useInvalidatingMutation } from "../lib/queries";

const PRESETS = [
  "Run a full security posture assessment",
  "Triage vulnerabilities and prioritise remediation",
  "Investigate suspicious login activity and build a timeline",
  "Review compliance against CIS-inspired controls",
];

export default function WorkflowLauncher({ onStarted }: { onStarted?: (w: Workflow) => void }) {
  const { can } = useAuth();
  const envs = useEnvironments();
  const [task, setTask] = useState(PRESETS[0]);
  const [env, setEnv] = useState("");
  const [dry, setDry] = useState(true);
  const m = useInvalidatingMutation((v: { task: string; environment_ids: string[]; dry_run: boolean }) => api<Workflow>("/workflows", { json: v }), ALL_DATA_KEYS);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    m.mutate({ task, environment_ids: env ? [env] : [], dry_run: dry }, { onSuccess: (w) => onStarted?.(w) });
  };
  if (!can("run_workflows")) return <p className="text-sm text-silver">Your role cannot launch workflows.</p>;
  return (
    <form onSubmit={submit} className="space-y-3" aria-label="Launch workflow">
      <label className="block"><span className="label">Task for COMMANDER</span>
        <textarea className="field mt-1.5 h-20 resize-none" value={task} onChange={(e) => setTask(e.target.value)} minLength={3} maxLength={4000} required /></label>
      <div className="flex flex-wrap gap-1.5">{PRESETS.map((p) => <button type="button" key={p} onClick={() => setTask(p)} className="border border-line px-2 py-1 text-[11px] text-silver hover:border-accent/50 hover:text-bone">{p.split(" ").slice(0, 3).join(" ")}…</button>)}</div>
      <div className="flex flex-wrap items-end gap-3">
        <label className="block min-w-[180px] flex-1"><span className="label">Scope</span>
          <select className="field mt-1.5" value={env} onChange={(e) => setEnv(e.target.value)}>
            <option value="">All authorised environments</option>
            {envs.data?.filter((x) => x.authorized).map((x) => <option key={x.id} value={x.id}>{x.name}{x.source === "demo" ? " (demo)" : ""}</option>)}
          </select></label>
        <label className="flex items-center gap-2 pb-2 text-xs text-silver"><input type="checkbox" checked={dry} onChange={(e) => setDry(e.target.checked)} className="accent-accent" /> Dry-run proposals</label>
        <button className="btn" disabled={m.isPending}><Play className="h-3.5 w-3.5" />{m.isPending ? "Dispatching" : "Execute"}</button>
      </div>
      {m.isError && <p role="alert" className="text-sm text-crit">{(m.error as ApiError).message}</p>}
      {m.data?.status === "failed" && <p role="alert" className="text-sm text-crit">{m.data.error}</p>}
    </form>
  );
}
