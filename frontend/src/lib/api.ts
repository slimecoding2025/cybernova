/** Typed API client. Cookies carry the session; the CSRF token lives only in memory. */
export class ApiError extends Error {
  constructor(public status: number, message: string, public details?: unknown) {
    super(message);
  }
}

let csrf = "";
let onUnauthorized: (() => void) | null = null;
export const setCsrf = (t: string) => { csrf = t; };
export const setUnauthorizedHandler = (fn: (() => void) | null) => { onUnauthorized = fn; };

export async function api<T = any>(path: string, init: RequestInit & { json?: unknown; form?: FormData } = {}): Promise<T> {
  const headers = new Headers(init.headers);
  let body = init.body as BodyInit | undefined;
  if (init.json !== undefined) { headers.set("Content-Type", "application/json"); body = JSON.stringify(init.json); }
  if (init.form) body = init.form;
  const method = (init.method ?? (body ? "POST" : "GET")).toUpperCase();
  if (method !== "GET" && csrf) headers.set("X-CSRF-Token", csrf);
  let res: Response;
  try {
    res = await fetch(`/api${path}`, { ...init, method, headers, body, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "Cannot reach the CYBERNOVA API. Check that the backend is running.");
  }
  if (res.status === 401 && !path.startsWith("/auth/login")) onUnauthorized?.();
  if (!res.ok) {
    let detail: any = null;
    try { detail = await res.json(); } catch { /* non-JSON error body */ }
    const msg = typeof detail?.detail === "string" ? detail.detail : res.status === 429 ? "Too many requests — slow down" : `Request failed (${res.status})`;
    throw new ApiError(res.status, msg, detail);
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AgentState = "idle" | "processing" | "completed" | "warning" | "error";
export type Source = "demo" | "scan";

export interface User { id: string; email: string; display_name: string; role: string; permissions: string[] }
export interface Agent {
  key: string; number: number; name: string; role: string; description: string; responsibilities: string[]; tools: string[]; reads_from: string[];
  permissions: { writes: string[]; can_execute_infrastructure_changes: boolean; can_run_shell: boolean };
  state: AgentState; last_execution_at: string | null; last_error?: string | null;
  stats: { executions: number; succeeded: number; degraded: number; failed: number; avg_latency_ms: number; tokens: number; cost_usd: number | null };
  config: { enabled: boolean; model: string; temperature: number; max_tokens: number; timeout_s: number; system_prompt_override: string | null; default_system_prompt: string };
  output_schema: any;
}
export interface Overview {
  provenance: { has_demo: boolean; has_verified: boolean };
  environments: number; running_workflows: number; pending_approvals: number;
  assets: { total: number; exposed: number; quarantined: number };
  vulnerabilities: Record<string, number>;
  alerts: { open: number; by_severity: Record<string, number> };
  compliance: { passed: number; failed: number; score: number | null };
  top_vulnerabilities: Vulnerability[]; recent_alerts: Alert[]; recent_incidents: Incident[];
  recent_workflows: { id: string; task: string; task_type: string; status: string; created_at: string }[];
  model_usage_24h: { requests: number; tokens: number; cost_usd: number | null; successes: number };
}
export interface Environment { id: string; name: string; provider: string; account_ref: string; description: string; authorized: boolean; source: Source; counts: Record<string, number> }
export interface Asset { id: string; environment_id: string; name: string; asset_type: string; exposure: string; criticality: string; region: string; configuration: any; relationships: { type: string; target: string }[]; source: Source; quarantined: boolean; vulnerabilities?: any[]; findings?: any[] }
export interface Alert { id: string; rule: string; title: string; description: string; severity: Severity; status: string; confidence: number; related_assets: string[]; indicators: any; first_seen: string | null; last_seen: string | null; source: Source; incident_id: string | null; evidence?: any[] }
export interface Vulnerability { id: string; cve_id: string; package: string; installed_version: string; fixed_version: string; title: string; description: string; severity: Severity; cvss_score: number | null; cvss_vector: string; exploit_known: boolean; priority_score: number; status: string; scanner: string; target: string; asset: string | null; source: Source; references: string[] }
export interface Finding { id: string; category: string; rule_id: string; title: string; severity: Severity; status: string; asset: string | null; framework: string; remediation: string; scanner: string; target: string; source: Source }
export interface Incident { id: string; title: string; summary: string; severity: Severity; status: string; source: Source; alert_count: number; created_at: string; timeline?: any[]; hypotheses?: any[]; alerts?: Alert[] }
export interface Workflow { id: string; task: string; task_type: string; status: string; dry_run: boolean; provenance: string; tokens_used: number; cost_usd: number | null; created_at: string; started_at: string | null; finished_at: string | null; error: string | null; steps: { key: string; depends_on: string[]; status: string; purpose: string; execution_id: string | null; started_at: string | null; finished_at: string | null }[]; budgets: Record<string, number>; report?: any }
export interface Proposal { id: string; title: string; rationale: string; action_type: string; target_ref: string; risk_level: string; risk_notes: string; consequential: boolean; status: string; created_by: string; source: Source; execution_mode: "automatic" | "manual"; reversible: boolean; has_dry_run: boolean; created_at: string; action_args?: any; generated_patch?: string; dry_run_result?: any; execution_result?: any; rollback_info?: any; approvals?: { id: string; decision: string; comment: string; created_at: string; user: string }[] }
export interface Execution { id: string; agent: string; workflow_id: string | null; status: string; model: string; error: string | null; prompt_tokens: number; completion_tokens: number; cost_usd: number | null; latency_ms: number; started_at: string; finished_at: string | null; summary: string; output?: any; logs?: any[]; tool_calls?: any[]; model_requests?: any[]; input_summary?: any }
