import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import Login from "../pages/Login";
import { mockFetch, meRoute, renderApp } from "./helpers";

afterEach(() => vi.unstubAllGlobals());
describe("Login", () => {
  it("shows the server error on failed sign-in", async () => {
    mockFetch((u) => meRoute(null)(u) ?? (u === "/api/auth/login" ? { status: 401, body: { detail: "Invalid credentials" } } : undefined));
    renderApp(<Login />, null);
    await userEvent.type(screen.getByLabelText(/operator email/i), "a@x.io");
    await userEvent.type(screen.getByLabelText(/passphrase/i), "wrongpassword!");
    await userEvent.click(screen.getByRole("button", { name: /authenticate/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid credentials");
  });
  it("posts credentials as JSON", async () => {
    const calls = mockFetch((u) => meRoute(null)(u) ?? (u === "/api/auth/login" ? { body: { user: { id: "1", email: "a@x.io", display_name: "A", role: "admin", permissions: [] }, csrf_token: "t" } } : undefined));
    renderApp(<Login />, null);
    await userEvent.type(screen.getByLabelText(/operator email/i), "a@x.io");
    await userEvent.type(screen.getByLabelText(/passphrase/i), "correct horse battery");
    await userEvent.click(screen.getByRole("button", { name: /authenticate/i }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/auth/login")).toBe(true));
    const c = calls.find((x) => x.url === "/api/auth/login")!; expect(JSON.parse(c.init!.body as string)).toEqual({ email: "a@x.io", password: "correct horse battery" });
  });
});
