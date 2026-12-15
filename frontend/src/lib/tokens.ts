import type { AgentState, Severity } from "./api";

export const SEV_COLOR: Record<Severity, string> = { critical: "#FF5A52", high: "#F0A640", medium: "#D8C26A", low: "#7FB2E5", info: "#9A968B" };
export const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
export const STATE_COLOR: Record<AgentState, string> = { idle: "#9A968B", processing: "#C8F25C", completed: "#4CCB9A", warning: "#F0A640", error: "#FF5A52" };
export const STATE_LABEL: Record<AgentState, string> = { idle: "Idle", processing: "Processing", completed: "Completed", warning: "Warning", error: "Error" };

export const fmtNum = (n: number | null | undefined) => (n == null ? "—" : n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n));
export const fmtCost = (n: number | null | undefined) => (n == null ? "n/a" : n < 0.01 ? `$${n.toFixed(5)}` : `$${n.toFixed(3)}`);
export const fmtMs = (n: number) => (n >= 1000 ? `${(n / 1000).toFixed(1)}s` : `${n}ms`);
export function ago(iso: string | null | undefined): string {
  if (!iso) return "—";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
export const fmtTime = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString(undefined, { hour12: false }) : "—");
