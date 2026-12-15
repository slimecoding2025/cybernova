import { useState } from "react";
import { Empty, ErrorState, Loading, PageHeader, Panel, Stat, Tabs } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ALL_DATA_KEYS, useAudit, useInvalidatingMutation, useSystemStatus, useUsers } from "../lib/queries";
import { fmtTime } from "../lib/tokens";

type Tab = "system" | "account" | "users" | "audit";

function Account() {
  const { user } = useAuth();
  const [f, setF] = useState({ current_password: "", new_password: "" });
  const pw = useInvalidatingMutation((v: typeof f) => api("/auth/password", { json: v }), []);
  const pref = useInvalidatingMutation((v: Record<string, unknown>) => api("/auth/preferences", { method: "PATCH", json: v }), []);
  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <Panel title="Profile" index="A"><dl className="space-y-2 text-sm"><div><dt className="label">Email</dt><dd className="num">{user?.email}</dd></div><div><dt className="label">Role</dt><dd className="num uppercase">{user?.role}</dd></div><div><dt className="label">Permissions</dt><dd className="num text-xs text-silver">{user?.permissions.join(", ")}</dd></div></dl>
        <label className="mt-4 flex items-center gap-2 text-sm"><input type="checkbox" onChange={(e) => pref.mutate({ reduced_motion: e.target.checked })} /> Prefer reduced motion (also follows your OS setting)</label></Panel>
      <Panel title="Change password" index="B"><form className="space-y-3" onSubmit={(e) => { e.preventDefault(); pw.mutate(f, { onSuccess: () => setF({ current_password: "", new_password: "" }) }); }}>
        <label className="block"><span className="label">Current password</span><input type="password" autoComplete="current-password" className="field mt-1.5" value={f.current_password} onChange={(e) => setF({ ...f, current_password: e.target.value })} required /></label>
        <label className="block"><span className="label">New password (min 12 chars)</span><input type="password" autoComplete="new-password" className="field mt-1.5" value={f.new_password} onChange={(e) => setF({ ...f, new_password: e.target.value })} required minLength={12} /></label>
        <button className="btn" disabled={pw.isPending}>Update password</button>
        {pw.isError && <p role="alert" className="text-sm text-crit">{(pw.error as ApiError).message}</p>}{pw.isSuccess && <p className="text-sm text-ok">Password updated.</p>}</form></Panel>
      <div className="lg:col-span-2"><DeleteAccount /></div>
    </div>
  );
}

function DeleteAccount() {
  const { logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [pw, setPw] = useState("");
  const del = useInvalidatingMutation((password: string) => api("/auth/me", { method: "DELETE", json: { password } }), []);
  return (
    <Panel title="Delete account" index="C">
      <p className="text-sm text-silver">Permanently removes your sign-in. Sessions end immediately. If you have recorded approval decisions, they are kept for the audit trail but your name and email are erased.</p>
      {!open ? <button className="btn btn-danger mt-3" onClick={() => setOpen(true)}>Delete my account</button> : (
        <form className="mt-3 space-y-3" onSubmit={(e) => { e.preventDefault(); del.mutate(pw, { onSuccess: () => { void logout().catch(() => undefined); } }); }} aria-label="Confirm account deletion">
          <label className="block"><span className="label">Enter your password to confirm</span><input type="password" autoComplete="current-password" className="field mt-1.5" value={pw} onChange={(e) => setPw(e.target.value)} required /></label>
          <div className="flex gap-2"><button className="btn btn-danger" disabled={del.isPending || !pw}>Permanently delete</button><button type="button" className="btn btn-ghost" onClick={() => { setOpen(false); setPw(""); }}>Cancel</button></div>
          {del.isError && <p role="alert" className="text-sm text-crit">{(del.error as ApiError).message}</p>}
        </form>)}
    </Panel>
  );
}

function Users() {
  const q = useUsers(true);
  const [f, setF] = useState({ email: "", display_name: "", password: "", role: "analyst" });
  const create = useInvalidatingMutation((v: typeof f) => api("/auth/users", { json: v }), [["users"]]);
  const patch = useInvalidatingMutation((v: { id: string; body: object }) => api(`/auth/users/${v.id}`, { method: "PATCH", json: v.body }), [["users"]]);
  return (
    <div className="space-y-5">
      <Panel title="Create user" index="A"><form className="grid gap-3 sm:grid-cols-5" onSubmit={(e) => { e.preventDefault(); create.mutate(f, { onSuccess: () => setF({ ...f, email: "", display_name: "", password: "" }) }); }}>
        <input className="field" type="email" placeholder="email" aria-label="Email" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
        <input className="field" placeholder="display name" aria-label="Display name" required value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} />
        <input className="field" type="password" placeholder="password (12+)" aria-label="Password" required minLength={12} autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
        <select className="field" aria-label="Role" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{["admin", "analyst", "approver", "viewer"].map((r) => <option key={r}>{r}</option>)}</select>
        <button className="btn justify-center" disabled={create.isPending}>Create</button>
        {create.isError && <p role="alert" className="text-sm text-crit sm:col-span-5">{(create.error as ApiError).message}</p>}</form></Panel>
      {q.isLoading ? <Loading /> : q.isError ? <ErrorState error={q.error} /> : (
        <Panel title="Users" index="B" pad={false}><table className="w-full"><thead><tr><th className="th">Email</th><th className="th">Role</th><th className="th">Active</th><th className="th" /></tr></thead>
          <tbody>{q.data!.map((u) => <tr key={u.id}><td className="td num text-sm">{u.email}</td><td className="td"><select className="field w-auto py-1" aria-label={`Role for ${u.email}`} value={u.role} onChange={(e) => patch.mutate({ id: u.id, body: { role: e.target.value } })}>{["admin", "analyst", "approver", "viewer"].map((r) => <option key={r}>{r}</option>)}</select></td>
            <td className="td num text-xs">{u.is_active === false ? "disabled" : "active"}</td><td className="td"><button className="btn btn-ghost" onClick={() => patch.mutate({ id: u.id, body: { is_active: u.is_active === false } })}>{u.is_active === false ? "Enable" : "Disable"}</button></td></tr>)}</tbody></table>
          {patch.isError && <p role="alert" className="p-3 text-sm text-crit">{(patch.error as ApiError).message}</p>}</Panel>)}
    </div>
  );
}

function Audit() {
  const q = useAudit();
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} retry={() => q.refetch()} />;
  if (!q.data?.length) return <Empty title="No audit events" />;
  return <Panel title="Audit log" index="A" pad={false}><div className="max-h-[560px] overflow-auto"><table className="w-full"><thead><tr><th className="th">Time</th><th className="th">Actor</th><th className="th">Action</th><th className="th">Resource</th><th className="th">Outcome</th><th className="th">IP</th></tr></thead>
    <tbody>{q.data.map((e) => <tr key={e.id}><td className="td num text-[11px]">{fmtTime(e.time)}</td><td className="td num text-xs">{e.actor}</td><td className="td num text-xs">{e.action}</td><td className="td num text-[11px] text-silver">{e.resource_type} {e.resource_id?.slice(0, 8)}</td><td className={`td num text-xs ${e.outcome === "success" ? "text-ok" : "text-crit"}`}>{e.outcome}</td><td className="td num text-[11px] text-silver">{e.ip}</td></tr>)}</tbody></table></div></Panel>;
}

function System() {
  const { can } = useAuth();
  const s = useSystemStatus();
  const add = useInvalidatingMutation(() => api("/system/demo-data", { method: "POST" }), ALL_DATA_KEYS);
  const del = useInvalidatingMutation(() => api("/system/demo-data", { method: "DELETE" }), ALL_DATA_KEYS);
  if (s.isLoading) return <Loading />;
  if (s.isError) return <ErrorState error={s.error} retry={() => s.refetch()} />;
  const d = s.data;
  const row = (k: string, v: unknown) => <div key={k} className="flex justify-between border-b border-line py-1.5 text-sm"><span className="text-silver">{k}</span><span className="num text-xs">{String(v)}</span></div>;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-5 sm:grid-cols-4"><Panel><Stat label="Version" value={d.version} /></Panel><Panel><Stat label="Database" value={d.database} /></Panel><Panel><Stat label="Rate limiter" value={d.rate_limiter} /></Panel><Panel><Stat label="OpenRouter" value={d.openrouter_configured ? "configured" : "not set"} tone={d.openrouter_configured ? "#4CCB9A" : "#F0A640"} /></Panel></div>
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Security configuration" index="A">{row("Environment", d.environment)}{row("Secure cookies", d.cookie_secure)}{row("Session TTL (min)", d.session_ttl_minutes)}{row("Max failed logins", d.limits.max_failed_logins)}{row("Lockout (min)", d.limits.lockout_minutes)}{row("Rate limit / min", d.limits.rate_limit_per_minute)}{row("Login rate limit / min", d.limits.login_rate_limit_per_minute)}{row("Max upload bytes", d.limits.max_upload_bytes)}{row("CORS origins", d.cors_origins.join(", ") || "none")}</Panel>
        <Panel title="Workflow budgets" index="B">{row("Max steps", d.budgets.max_steps)}{row("Time budget (s)", d.budgets.time_budget_s)}{row("Token budget", d.budgets.token_budget)}{Object.entries(d.counts).map(([k, v]) => row(k, v))}<p className="mt-3 text-xs text-silver">Per-agent models and prompts are edited in Agent Intelligence. Secrets (API key, SECRET_KEY) are environment variables and are never shown here.</p></Panel></div>
      {can("manage_users") && <Panel title="Demonstration data" index="C"><p className="mb-3 text-sm text-silver">Loads a clearly-labelled synthetic environment (documentation IP ranges) for evaluating the UI. Demo records are tagged DEMO everywhere and are never mixed into verified scan results; removing them deletes only demo records.</p>
        <div className="flex gap-2"><button className="btn" disabled={add.isPending} onClick={() => add.mutate(undefined as never)}>Load demo data</button><button className="btn btn-danger" disabled={del.isPending} onClick={() => confirm("Remove all demo data?") && del.mutate(undefined as never)}>Remove demo data</button></div>
        {(add.isError || del.isError) && <p role="alert" className="mt-2 text-sm text-crit">{((add.error || del.error) as ApiError).message}</p>}</Panel>}
    </div>
  );
}

export default function SystemSettings() {
  const { can } = useAuth();
  const [tab, setTab] = useState<Tab>("system");
  const tabs: { id: Tab; label: string }[] = [{ id: "system", label: "System" }, { id: "account", label: "Account" }, ...(can("manage_users") ? [{ id: "users" as Tab, label: "Users" }] : []), ...(can("view_audit") ? [{ id: "audit" as Tab, label: "Audit log" }] : [])];
  return (<div><PageHeader eyebrow="System Settings" title="System Settings" subtitle="Security posture, users, audit trail and demonstration data." />
    <Tabs<Tab> tabs={tabs} value={tab} onChange={setTab} /><div className="mt-5">{tab === "system" ? <System /> : tab === "account" ? <Account /> : tab === "users" ? <Users /> : <Audit />}</div></div>);
}
