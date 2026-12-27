import { readdirSync } from "node:fs";
import { join } from "node:path";
import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildCsp, newNonce } from "@/lib/csp";
import proxy, { config } from "@/proxy";

const rule = (csp: string, name: string) => csp.split("; ").find((d) => d.startsWith(`${name} `));
const get = (path: string, headers?: Record<string, string>) => proxy(new NextRequest(`http://localhost:3000${path}`, { headers }));

afterEach(() => vi.unstubAllEnvs());

describe("page policy", () => {
  it("allows scripts by nonce only", () => {
    const csp = buildCsp("abc");
    expect(rule(csp, "script-src")).toBe("script-src 'self' 'nonce-abc' 'strict-dynamic'");
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp.match(/unsafe-inline/g)).toHaveLength(1); // styles
    expect(buildCsp("abc", { dev: true })).toContain("'unsafe-eval'");
  });

  it("uses 128 random bits", () => {
    const all = new Set(Array.from({ length: 200 }, newNonce));
    expect(all.size).toBe(200);
    for (const n of all) expect(atob(n)).toHaveLength(16);
  });

  it("is sent on every page, new each time, and handed to the renderer", () => {
    const [a, b] = [get("/ro/login"), get("/ro/login")];
    const csp = a.headers.get("content-security-policy")!;
    expect(csp).toContain("'nonce-");
    expect(b.headers.get("content-security-policy")).not.toBe(csp);
    expect(a.headers.get("x-middleware-request-content-security-policy")).toBe(csp);
    expect(a.headers.get("content-security-policy-report-only")).toBeNull();
  });

  it("does not take a nonce from the browser", () => {
    const csp = get("/ro", { "content-security-policy": "script-src 'nonce-mine'" }).headers.get("content-security-policy");
    expect(csp).not.toContain("nonce-mine");
  });

  it("only reports when asked to, and only for that exact value", () => {
    vi.stubEnv("CSP_REPORT_ONLY", "true");
    const res = get("/en");
    expect(res.headers.get("content-security-policy")).toBeNull();
    expect(res.headers.get("content-security-policy-report-only")).toContain("'nonce-");
    vi.stubEnv("CSP_REPORT_ONLY", "false");
    expect(get("/en").headers.get("content-security-policy")).toContain("'nonce-");
  });
});

/** Every address a page.tsx answers, with a sample value for each parameter. */
function pages(dir: string, at = ""): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (e.isFile()) return e.name === "page.tsx" ? [at || "/"] : [];
    if (e.name === "api") return [];
    const part = e.name.startsWith("(") ? "" : `/${e.name === "[locale]" ? "ro" : e.name.replace(/^\[.*\]$/, "a.b")}`;
    return pages(join(dir, e.name), at + part);
  });
}

describe("the proxy sees every page", () => {
  const matches = (path: string) => config.matcher.some((m) => new RegExp(`^${m}$`).test(path));

  it("including any page added later", () => {
    const all = pages(join(process.cwd(), "src/app"));
    expect(all.length).toBeGreaterThan(50);
    expect(all.filter((p) => !matches(p))).toEqual([]);
    for (const p of ["/", "/ro/unknown", "/ro/a.b", "/x.html", "/apiary"]) expect(matches(p), p).toBe(true);
  });

  it("but not files and the API", () => {
    for (const p of ["/api/v1/health/live", "/_next/static/chunks/a.js", "/icon.svg"]) expect(matches(p), p).toBe(false);
  });
});
