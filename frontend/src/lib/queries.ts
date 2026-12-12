import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Agent, type Alert, type Asset, type Environment, type Execution, type Finding, type Incident, type Overview, type Proposal, type Vulnerability, type Workflow } from "./api";

const qs = (o: Record<string, string | number | undefined | null>) => {
  const p = new URLSearchParams();
  Object.entries(o).forEach(([k, v]) => v != null && v !== "" && p.set(k, String(v)));
  const s = p.toString();
  return s ? `?${s}` : "";
};

export const useOverview = () => useQuery({ queryKey: ["overview"], queryFn: () => api<Overview>("/overview"), refetchInterval: 8000 });
export const useAgents = () => useQuery({ queryKey: ["agents"], queryFn: () => api<Agent[]>("/agents"), refetchInterval: 4000 });
export const useExecutions = (key: string) => useQuery({ queryKey: ["executions", key], queryFn: () => api<Execution[]>(`/agents/${key}/executions?limit=50`), refetchInterval: 6000 });
export const useExecution = (id: string | null) => useQuery({ queryKey: ["execution", id], queryFn: () => api<Execution>(`/executions/${id}`), enabled: !!id });
export const useEnvironments = () => useQuery({ queryKey: ["envs"], queryFn: () => api<Environment[]>("/environments") });
export const useAssets = (f: Record<string, string> = {}) => useQuery({ queryKey: ["assets", f], queryFn: () => api<Asset[]>(`/assets${qs(f)}`) });
export const useAsset = (id: string | null) => useQuery({ queryKey: ["asset", id], queryFn: () => api<Asset>(`/assets/${id}`), enabled: !!id });
export const useAlerts = (f: Record<string, string> = {}) => useQuery({ queryKey: ["alerts", f], queryFn: () => api<Alert[]>(`/alerts${qs(f)}`), refetchInterval: 10000 });
export const useAlert = (id: string | null) => useQuery({ queryKey: ["alert", id], queryFn: () => api<Alert>(`/alerts/${id}`), enabled: !!id });
export const useVulns = (f: Record<string, string> = {}) => useQuery({ queryKey: ["vulns", f], queryFn: () => api<Vulnerability[]>(`/vulnerabilities${qs(f)}`) });
export const useFindings = (f: Record<string, string> = {}) => useQuery({ queryKey: ["findings", f], queryFn: () => api<Finding[]>(`/findings${qs(f)}`) });
export const useComplianceSummary = () => useQuery({ queryKey: ["compliance"], queryFn: () => api<any>("/compliance/summary") });
export const useIncidents = () => useQuery({ queryKey: ["incidents"], queryFn: () => api<Incident[]>("/incidents") });
export const useIncident = (id: string | null) => useQuery({ queryKey: ["incident", id], queryFn: () => api<Incident>(`/incidents/${id}`), enabled: !!id });
export const useWorkflows = () => useQuery({ queryKey: ["workflows"], queryFn: () => api<Workflow[]>("/workflows?limit=30"), refetchInterval: 4000 });
export const useWorkflow = (id: string | null) => useQuery({
  queryKey: ["workflow", id], queryFn: () => api<Workflow>(`/workflows/${id}`), enabled: !!id,
  refetchInterval: (q) => (q.state.data && ["pending", "running"].includes(q.state.data.status) ? 1500 : false),
});
export const useProposals = (status?: string) => useQuery({ queryKey: ["proposals", status], queryFn: () => api<Proposal[]>(`/response/proposals${qs({ status })}`), refetchInterval: 8000 });
export const useProposal = (id: string | null) => useQuery({ queryKey: ["proposal", id], queryFn: () => api<Proposal>(`/response/proposals/${id}`), enabled: !!id });
export const useUsage = () => useQuery({ queryKey: ["usage"], queryFn: () => api<any>("/usage"), refetchInterval: 10000 });
export const useSystemStatus = () => useQuery({ queryKey: ["system"], queryFn: () => api<any>("/system/status") });
export const useAudit = (action?: string) => useQuery({ queryKey: ["audit", action], queryFn: () => api<any[]>(`/audit${qs({ action, limit: 150 })}`) });
export const useProviders = () => useQuery({ queryKey: ["providers"], queryFn: () => api<any[]>("/providers") });
export const useUsers = (enabled: boolean) => useQuery({ queryKey: ["users"], queryFn: () => api<any[]>("/auth/users"), enabled });

export function useInvalidatingMutation<V, R = unknown>(fn: (v: V) => Promise<R>, keys: string[][]) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: fn, onSuccess: () => keys.forEach((k) => qc.invalidateQueries({ queryKey: k })) });
}
export const ALL_DATA_KEYS = [["overview"], ["agents"], ["alerts"], ["vulns"], ["findings"], ["incidents"], ["workflows"], ["proposals"], ["assets"], ["envs"], ["compliance"], ["usage"]];
