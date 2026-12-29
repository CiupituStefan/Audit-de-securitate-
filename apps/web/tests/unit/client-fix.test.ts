import { describe, expect, it } from "vitest";
import { FIX_RESULTS, FIX_STATUSES, FIX_VARIANT, VIEWS, clientFixMemberships, fixAdvice, fixTitle, inView, shareable, updateKinds, usableEvidence, type ClientFix } from "@/lib/client-fix";
import type { Evidence } from "@/lib/technical";

const entry = (over: Partial<ClientFix> = {}): ClientFix => ({
  id: "e1",
  label: "REM-001",
  kind: "finding",
  title: "TLS certificate expired",
  rule_id: "tls.cert_expired",
  cve: null,
  kev: false,
  framework: null,
  control_id: null,
  conclusion: null,
  target: "10.0.0.1:443",
  asset: "web",
  status: "OPEN",
  severity: "high",
  found_at: "2026-12-01T10:00:00Z",
  owner: { id: "u1", full_name: "Oana Owner", email: "oana@example.test" },
  owner_active: true,
  due_date: "2027-01-10",
  overdue: false,
  accepted_until: null,
  declared_fixed_at: null,
  verified_at: null,
  proposal_open: false,
  version: 1,
  ...over,
});

describe("views of the client's list", () => {
  it("has the non-compliances as one of them, until they are verified", () => {
    const gap = entry({ kind: "compliance", severity: null, conclusion: "NON_COMPLIANT" });
    expect(inView(gap, "compliance", "x")).toBe(true);
    expect(inView(entry(), "compliance", "x")).toBe(false);
    expect(inView({ ...gap, status: "VERIFIED" }, "compliance", "x")).toBe(false);
  });

  it("keeps a declared fix among the problems to fix: nobody verified it", () => {
    expect(inView(entry({ status: "DECLARED_FIXED" }), "active", "x")).toBe(true);
    expect(inView(entry({ status: "DECLARED_FIXED" }), "declared", "x")).toBe(true);
    expect(FIX_VARIANT.DECLARED_FIXED).not.toBe("success");
    expect(inView(entry({ status: "ACCEPTED" }), "active", "x")).toBe(false);
    expect(inView(entry({ status: "VERIFIED" }), "active", "x")).toBe(false);
  });

  it("filters by owner, date, exploitation and status", () => {
    expect(inView(entry(), "mine", "u1")).toBe(true);
    expect(inView(entry(), "mine", "u2")).toBe(false);
    expect(inView(entry({ overdue: true }), "overdue", "x")).toBe(true);
    expect(inView(entry({ owner_active: false }), "no_owner", "x")).toBe(true);
    expect(inView(entry({ owner_active: false, status: "VERIFIED" }), "no_owner", "x")).toBe(false);
    expect(inView(entry({ kev: true }), "kev", "x")).toBe(true);
    expect(inView(entry({ status: "ACCEPTED" }), "accepted", "x")).toBe(true);
    expect(inView(entry({ status: "VERIFIED" }), "verified", "x")).toBe(true);
    for (const status of FIX_STATUSES) expect(VIEWS.filter((v) => inView(entry({ status }), v, "u1"))).toContain("all");
    expect(shareable(entry({ status: "VERIFIED" }))).toBe(false);
    expect(shareable(entry({ status: "ACCEPTED" }))).toBe(true);
  });
});

it("offers the owner the same actions as the API, never a verification", () => {
  for (const s of ["OPEN", "IN_PROGRESS"] as const) {
    expect(updateKinds(s, false)).toEqual(["progress", "due_date", "done"]);
    expect(updateKinds(s, true)).toEqual(["progress", "done"]);
  }
  expect(updateKinds("DECLARED_FIXED", false)).toEqual(["progress", "reopen"]);
  expect(updateKinds("ACCEPTED", false)).toEqual(["progress"]);
  expect(updateKinds("VERIFIED", false)).toEqual([]);
  expect(FIX_RESULTS).toEqual(["FIXED", "NOT_FIXED", "NOT_VERIFIED"]);
});

it("names a finding by its rule in the reader's language and a vulnerability as it is", () => {
  const t = Object.assign((k: string) => `ro:${k}`, { has: (k: string) => k.startsWith("rules.tls_") });
  expect(fixTitle(t, entry())).toBe("ro:rules.tls_cert_expired.title");
  expect(fixTitle(t, entry({ rule_id: "other.rule" }))).toBe("TLS certificate expired");
  expect(fixTitle(t, entry({ rule_id: null, title: "CVE-1 — x" }))).toBe("CVE-1 — x");
  expect(fixAdvice(t, { rule_id: null, recommendation: null })).toBe("—");
});

it("offers only evidence that was neither rejected nor disposed of", () => {
  const e = (id: string, over: object) => ({ id, validation: "received", disposed_at: null, ...over }) as Evidence;
  expect(usableEvidence([e("a", {}), e("b", { validation: "rejected" }), e("c", { disposed_at: "2026-01-01" }), e("d", { validation: "reviewed" })]).map((x) => x.id)).toEqual(["a", "d"]);
});

it("shows the menu entry to the client roles that may read the list", () => {
  const list = ["client_admin", "client_user", "viewer", "org_admin"].flatMap((role) => [
    { organization_kind: "client", role },
    { organization_kind: "provider", role },
  ]);
  expect(clientFixMemberships(list).map((m) => `${m.organization_kind}:${m.role}`)).toEqual(["client:client_admin", "client:client_user", "client:viewer"]);
});
