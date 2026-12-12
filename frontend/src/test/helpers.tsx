import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { AuthProvider } from "../lib/auth";

export const ADMIN = { id: "u1", email: "a@x.io", display_name: "A", role: "admin", permissions: ["read", "run_workflows", "manage_assets", "approve_response", "manage_agents", "manage_users", "view_audit"] };
export const VIEWER = { ...ADMIN, role: "viewer", permissions: ["read"] };

type Route = (url: string, init?: RequestInit) => { status?: number; body?: unknown } | undefined;
export function mockFetch(routes: Route) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fn = vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const r = routes(url, init) ?? { status: 404, body: { detail: "not mocked: " + url } };
    return new Response(JSON.stringify(r.body ?? {}), { status: r.status ?? 200, headers: { "Content-Type": "application/json" } });
  });
  vi.stubGlobal("fetch", fn);
  return calls;
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function renderApp(ui: ReactElement, _user: typeof ADMIN | null = ADMIN, path = "/") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchInterval: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}><MemoryRouter initialEntries={[path]}><AuthProvider>{ui}</AuthProvider></MemoryRouter></QueryClientProvider>);
}
export const meRoute = (u: typeof ADMIN | null) => (url: string) => url === "/api/auth/me" ? (u ? { body: { user: u, csrf_token: "csrf-tok" } } : { status: 401, body: { detail: "Not authenticated" } }) : undefined;
