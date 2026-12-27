import { describe, expect, it } from "vitest";
import { homePathFor, workspaceFor } from "@/lib/roles";
import { PLATFORM_MODULES, effectiveStatus } from "@/lib/modules";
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
  has_password: true,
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

  // Sprint 05.1 — controlled update. The previous assertion forced technicalAudit,
  // vulnerabilities and risk to "planned" although they ship with tests (Sprints 04-05.1).
  // They are now LIMITED (usable, partial scope) — never AVAILABLE — and the engines
  // that do not exist yet must still be PLANNED.
  // Sprint 06 — controlled update: report generation and compliance assessment ship with
  // tests and become LIMITED. The signature stays PLANNED: only a test-only sandbox signer
  // exists, no qualified provider is integrated.
  it("never claims the unbuilt audit engines exist", () => {
    const engines = ["aiAnalysis", "signature", "questionnaires"];
    for (const key of engines) expect(PLATFORM_MODULES.find((m) => m.key === key)?.status).toBe("planned");
  });

  it("shows the partially built engines as limited, never available", () => {
    for (const key of ["technicalAudit", "vulnerabilities", "risk", "reports", "compliance"]) {
      expect(PLATFORM_MODULES.find((m) => m.key === key)?.status).toBe("limited");
    }
  });

  it("uses only the four catalogue states and disables the technical engine at runtime", () => {
    for (const m of PLATFORM_MODULES) expect(["available", "limited", "planned"]).toContain(m.status);
    expect(effectiveStatus("technicalAudit", "limited", { technicalEngine: false })).toBe("disabled");
    expect(effectiveStatus("technicalAudit", "limited", { technicalEngine: true })).toBe("limited");
    expect(effectiveStatus("signature", "planned", { technicalEngine: false })).toBe("planned");
  });
});
