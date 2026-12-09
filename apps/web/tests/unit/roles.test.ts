import { describe, expect, it } from "vitest";
import { homePathFor, workspaceFor } from "@/lib/roles";
import { PLATFORM_MODULES } from "@/lib/modules";
import en from "@/messages/en.json";
import type { User } from "@/lib/types";

const base: User = {
  id: "1",
  email: "a@b.c",
  full_name: "A",
  locale: "ro",
  is_platform_admin: false,
  mfa_enabled: false,
  created_at: "",
  memberships: [],
};

describe("role routing", () => {
  it("sends provider members to the auditor workspace", () => {
    const m = { organization_id: "o", organization_name: "P", organization_kind: "provider", role: "auditor" } as const;
    expect(workspaceFor(m)).toBe("auditor");
    expect(homePathFor({ ...base, memberships: [m] })).toBe("/app/auditor");
  });

  it("sends client members to the client portal", () => {
    const m = { organization_id: "o", organization_name: "C", organization_kind: "client", role: "client_user" } as const;
    expect(homePathFor({ ...base, memberships: [m] })).toBe("/app/client");
  });

  it("sends users without organisation to settings", () => {
    expect(homePathFor(base)).toBe("/app/settings");
  });
});

describe("module registry", () => {
  it("lists all 18 modules, each translated", () => {
    expect(PLATFORM_MODULES).toHaveLength(18);
    for (const m of PLATFORM_MODULES) expect(Object.keys(en.Modules)).toContain(m.key);
  });

  it("never claims the audit engines are operational in this phase", () => {
    const engines = ["technicalAudit", "compliance", "vulnerabilities", "risk", "aiAnalysis", "reports", "signature"];
    for (const key of engines) expect(PLATFORM_MODULES.find((m) => m.key === key)?.status).toBe("planned");
  });
});
