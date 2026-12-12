import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, setCsrf, setUnauthorizedHandler } from "../lib/api";
import { mockFetch } from "./helpers";

afterEach(() => { vi.unstubAllGlobals(); setCsrf(""); setUnauthorizedHandler(null); });
describe("api client", () => {
  it("sends CSRF token on mutating requests only", async () => {
    const calls = mockFetch(() => ({ body: {} })); setCsrf("tok");
    await api("/x"); await api("/x", { json: { a: 1 } });
    expect(new Headers(calls[0].init?.headers).get("X-CSRF-Token")).toBeNull();
    expect(new Headers(calls[1].init?.headers).get("X-CSRF-Token")).toBe("tok");
    expect(calls[1].init?.method).toBe("POST"); expect(calls[1].init?.credentials).toBe("same-origin");
  });
  it("raises ApiError with server detail", async () => {
    mockFetch(() => ({ status: 422, body: { detail: "bad input" } }));
    await expect(api("/x")).rejects.toMatchObject({ status: 422, message: "bad input" });
  });
  it("calls the unauthorized handler on 401 except for login", async () => {
    const h = vi.fn(); setUnauthorizedHandler(h); mockFetch(() => ({ status: 401, body: { detail: "no" } }));
    await expect(api("/alerts")).rejects.toBeInstanceOf(ApiError); expect(h).toHaveBeenCalledTimes(1);
    await expect(api("/auth/login", { json: {} })).rejects.toBeInstanceOf(ApiError); expect(h).toHaveBeenCalledTimes(1);
  });
  it("turns network failure into a readable error", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("net"); }));
    await expect(api("/x")).rejects.toMatchObject({ status: 0 });
  });
  it("gives a friendly 429 message", async () => { mockFetch(() => ({ status: 429, body: {} })); await expect(api("/x")).rejects.toThrow(/too many/i); });
});
