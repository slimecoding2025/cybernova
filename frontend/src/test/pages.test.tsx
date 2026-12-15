import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import ComplianceCenter from "../pages/ComplianceCenter";
import ResponseCenter from "../pages/ResponseCenter";
import ThreatIntelligence from "../pages/ThreatIntelligence";
import VulnerabilityCenter from "../pages/VulnerabilityCenter";
import { ADMIN, VIEWER, meRoute, mockFetch, renderApp } from "./helpers";

afterEach(() => vi.unstubAllGlobals());
const proposal = (o: object = {}) => ({ id: "p1", title: "Quarantine web-01", rationale: "r", action_type: "internal.set_asset_quarantine", target_ref: "web-01", risk_level: "medium", risk_notes: "", consequential: true, status: "proposed", created_by: "guardian", source: "demo", execution_mode: "automatic", reversible: true, has_dry_run: false, created_at: new Date().toISOString(), action_args: {}, approvals: [], ...o });

describe("empty and error states", () => {
  it("Threat page shows an empty state with guidance", async () => {
    mockFetch((u) => meRoute(ADMIN)(u) ?? (u.startsWith("/api/alerts") ? { body: [] } : undefined));
    renderApp(<ThreatIntelligence />); expect(await screen.findByText(/no alerts/i)).toBeInTheDocument();
  });
  it("Vulnerability page shows API errors instead of crashing", async () => {
    mockFetch((u) => meRoute(ADMIN)(u) ?? (u.startsWith("/api/vulnerabilities") ? { status: 500, body: { detail: "db down" } } : undefined));
    renderApp(<VulnerabilityCenter />); expect((await screen.findAllByText(/db down/)).length).toBeGreaterThan(0);
  });
  it("Compliance shows n/a score when nothing evaluated", async () => {
    mockFetch((u) => meRoute(ADMIN)(u) ?? (u.startsWith("/api/compliance") ? { body: { passed: 0, failed: 0, score: null, by_framework: {}, failed_by_severity: {} } } : u.startsWith("/api/findings") ? { body: [] } : undefined));
    renderApp(<ComplianceCenter />); expect(await screen.findByText("n/a")).toBeInTheDocument();
  });
});

describe("Response Center approval workflow", () => {
  const routes = (calls: string[], p = proposal()) => (u: string) => meRoute(ADMIN)(u) ?? (u === "/api/response/proposals" || u.startsWith("/api/response/proposals?") ? { body: [p] } : u === "/api/response/proposals/p1" ? { body: p } : u.endsWith("/dry-run") ? (calls.push("dry-run"), { body: {} }) : u.endsWith("/approve") ? (calls.push("approve"), { body: {} }) : undefined);
  it("blocks approval until a dry-run exists", async () => {
    const calls: string[] = []; mockFetch(routes(calls));
    renderApp(<ResponseCenter />); await userEvent.click(await screen.findByText("Quarantine web-01"));
    const approve = await screen.findByRole("button", { name: /^approve$/i }); expect(approve).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: /run dry-run/i })); await waitFor(() => expect(calls).toContain("dry-run"));
  });
  it("allows approval after dry-run and sends CSRF + comment", async () => {
    const calls: string[] = [];
    const c = mockFetch(routes(calls, proposal({ status: "dry_run_done", has_dry_run: true, dry_run_result: { ok: true } })));
    renderApp(<ResponseCenter />); await userEvent.click(await screen.findByText("Quarantine web-01"));
    await userEvent.type(await screen.findByLabelText(/comment/i), "ok to proceed");
    const approve = screen.getByRole("button", { name: /^approve$/i }); expect(approve).toBeEnabled(); await userEvent.click(approve);
    await waitFor(() => expect(calls).toContain("approve"));
    const call = c.find((x) => x.url.endsWith("/approve"))!; expect(JSON.parse(call.init!.body as string)).toEqual({ comment: "ok to proceed" });
    expect(new Headers(call.init!.headers).get("X-CSRF-Token")).toBe("csrf-tok");
  });
  it("viewer cannot see decision controls", async () => {
    mockFetch((u) => meRoute(VIEWER)(u) ?? (u.startsWith("/api/response/proposals/p1") ? { body: proposal() } : u.startsWith("/api/response/proposals") ? { body: [proposal()] } : undefined));
    renderApp(<ResponseCenter />, VIEWER); await userEvent.click(await screen.findByText("Quarantine web-01"));
    expect(await screen.findByText(/can view but not decide/i)).toBeInTheDocument(); expect(screen.queryByRole("button", { name: /^approve$/i })).not.toBeInTheDocument();
  });
  it("manual-apply proposals state that the platform will not change infrastructure", async () => {
    mockFetch(routes([], proposal({ action_type: "config.patch", execution_mode: "manual", reversible: false })));
    renderApp(<ResponseCenter />); await userEvent.click(await screen.findByText("Quarantine web-01"));
    expect(await screen.findByText(/cannot and does not change external infrastructure/i)).toBeInTheDocument();
  });
});

import SystemSettings from "../pages/SystemSettings";
describe("Delete account", () => {
  it("requires the password and sends it to DELETE /auth/me", async () => {
    const calls = mockFetch((u, init) => meRoute(ADMIN)(u) ?? (u === "/api/auth/me" && init?.method === "DELETE" ? { body: { ok: true } } : u === "/api/auth/logout" ? { body: { ok: true } } : u.startsWith("/api/system/status") ? { status: 500, body: { detail: "x" } } : undefined));
    renderApp(<SystemSettings />);
    await userEvent.click(await screen.findByRole("tab", { name: "Account" }));
    await userEvent.click(await screen.findByRole("button", { name: /delete my account/i }));
    expect(screen.getByRole("button", { name: /permanently delete/i })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/enter your password/i), "My-Passw0rd!!");
    await userEvent.click(screen.getByRole("button", { name: /permanently delete/i }));
    await waitFor(() => expect(calls.some((c) => c.init?.method === "DELETE")).toBe(true));
    expect(JSON.parse(calls.find((c) => c.init?.method === "DELETE")!.init!.body as string)).toEqual({ password: "My-Passw0rd!!" });
  });
});
