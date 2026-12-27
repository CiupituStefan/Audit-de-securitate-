import { describe, expect, it } from "vitest";
import { FOLLOW_STATUSES, clientRiskMemberships, inView, shareable, updateKinds, type ClientRisk } from "@/lib/client-risk";

const entry = (over: Partial<ClientRisk> = {}): ClientRisk => ({
  id: "e1",
  label: "CRK-001",
  title: "Ransomware",
  status: "OPEN",
  level: "high",
  assessed_at: "2026-12-01T10:00:00Z",
  treatment: "mitigate",
  owner: { id: "u1", full_name: "Oana Owner", email: "oana@example.test" },
  owner_active: true,
  due_date: "2027-01-10",
  overdue: false,
  accepted_until: null,
  acceptance_expired: false,
  declared_done_at: null,
  proposal_open: false,
  merged_into: null,
  version: 1,
  ...over,
});

describe("views of the client's list", () => {
  it("keeps a declared treatment among the open risks: nobody verified it", () => {
    expect(inView(entry({ status: "DECLARED_DONE" }), "active", "x")).toBe(true);
    expect(inView(entry({ status: "ACCEPTED" }), "active", "x")).toBe(false);
    expect(inView(entry({ status: "CLOSED" }), "active", "x")).toBe(false);
  });

  it("filters by owner, date and acceptance", () => {
    expect(inView(entry(), "mine", "u1")).toBe(true);
    expect(inView(entry(), "mine", "u2")).toBe(false);
    expect(inView(entry({ overdue: true }), "overdue", "x")).toBe(true);
    expect(inView(entry({ owner_active: false }), "no_owner", "x")).toBe(true);
    expect(inView(entry({ owner_active: false, status: "CLOSED" }), "no_owner", "x")).toBe(false);
    expect(inView(entry({ status: "ACCEPTED", acceptance_expired: true }), "acceptance_expired", "x")).toBe(true);
    expect(inView(entry({ status: "ACCEPTED" }), "accepted", "x")).toBe(true);
    expect(inView(entry({ status: "CLOSED" }), "closed", "x")).toBe(true);
  });

  it("shows an entry marked as the same risk only under all", () => {
    const merged = entry({ merged_into: "CRK-002" });
    expect(inView(merged, "active", "u1")).toBe(false);
    expect(inView(merged, "mine", "u1")).toBe(false);
    expect(inView(merged, "all", "u1")).toBe(true);
    expect(shareable(merged)).toBe(false);
    expect(shareable(entry({ status: "CLOSED" }))).toBe(false);
    expect(shareable(entry({ status: "ACCEPTED" }))).toBe(true);
  });
});

describe("what the owner may record", () => {
  it("offers the same actions as the API for every status", () => {
    expect(updateKinds("OPEN", false)).toEqual(["progress", "due_date", "done"]);
    expect(updateKinds("OPEN", true)).toEqual(["progress", "done"]);
    expect(updateKinds("DECLARED_DONE", false)).toEqual(["progress", "reopen"]);
    expect(updateKinds("ACCEPTED", false)).toEqual(["progress"]);
    expect(updateKinds("CLOSED", false)).toEqual([]);
    expect(FOLLOW_STATUSES).toHaveLength(4);
  });
});

it("shows the menu entry to the client roles that may read the list", () => {
  const list = ["client_admin", "client_user", "viewer", "org_admin"].flatMap((role) => [
    { organization_kind: "client", role },
    { organization_kind: "provider", role },
  ]);
  expect(clientRiskMemberships(list).map((m) => `${m.organization_kind}:${m.role}`)).toEqual(["client:client_admin", "client:client_user", "client:viewer"]);
});
