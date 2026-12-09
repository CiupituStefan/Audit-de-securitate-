import { describe, expect, it } from "vitest";
import { auditManagerMemberships, auditorMembers, buildQuery, linesToList, totalPages } from "@/lib/audits";
import type { Member, Membership } from "@/lib/types";

const membership = (over: Partial<Membership>): Membership => ({
  organization_id: "o1",
  organization_name: "Org",
  organization_kind: "provider",
  role: "auditor",
  ...over,
});

const member = (over: Partial<Member>): Member => ({
  user_id: "u1",
  email: "a@example.com",
  full_name: "A",
  role: "auditor",
  mfa_enabled: true,
  is_active: true,
  ...over,
} as Member);

describe("auditManagerMemberships", () => {
  it("keeps only provider org_admin / lead_auditor memberships", () => {
    const list = [
      membership({ organization_id: "a", role: "lead_auditor" }),
      membership({ organization_id: "b", role: "org_admin" }),
      membership({ organization_id: "c", role: "auditor" }),
      membership({ organization_id: "d", organization_kind: "client", role: "org_admin" }),
    ];
    expect(auditManagerMemberships(list).map((m) => m.organization_id)).toEqual(["a", "b"]);
  });
});

describe("auditorMembers", () => {
  it("excludes inactive users and non-auditor roles", () => {
    const list = [
      member({ user_id: "1", role: "auditor" }),
      member({ user_id: "2", role: "lead_auditor" }),
      member({ user_id: "3", role: "auditor", is_active: false }),
      member({ user_id: "4", role: "viewer" }),
    ];
    expect(auditorMembers(list).map((m) => m.user_id)).toEqual(["1", "2"]);
  });
});

describe("linesToList", () => {
  it("trims entries and drops blank lines", () => {
    expect(linesToList(" 10.0.0.0/24 \r\n\n example.ro\n  ")).toEqual(["10.0.0.0/24", "example.ro"]);
  });
});

describe("buildQuery", () => {
  it("omits empty values and encodes the rest", () => {
    expect(buildQuery({ q: "a b&c", status: undefined, page: 2, empty: "", nil: null })).toBe("?q=a+b%26c&page=2");
    expect(buildQuery({ q: "" })).toBe("");
  });
});

describe("totalPages", () => {
  it("is at least one and rounds up", () => {
    expect(totalPages(0, 20)).toBe(1);
    expect(totalPages(41, 20)).toBe(3);
  });
});
