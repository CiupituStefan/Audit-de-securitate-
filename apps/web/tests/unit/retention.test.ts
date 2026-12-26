import { describe, expect, it } from "vitest";
import en from "@/messages/en.json";
import { ITEM_STATUSES, LIST_STATUSES, RETENTION_CLASSES, holdTarget, itemTotal, policyBody, retentionMemberships, splitMonths } from "@/lib/retention";
import { NOTIFICATION_KINDS } from "@/lib/types";

describe("retention helpers", () => {
  it("offers the page to a provider's administrators and the client's administrator only", () => {
    const m = (organization_kind: string, role: string) => ({ organization_kind, role });
    expect(retentionMemberships([m("provider", "org_admin"), m("client", "client_admin")])).toHaveLength(2);
    expect(retentionMemberships([m("provider", "lead_auditor"), m("provider", "auditor"), m("client", "client_user"), m("client", "viewer")])).toEqual([]);
  });

  it("reads months as years and months", () => {
    expect(splitMonths(120)).toEqual({ years: 10, months: 0 });
    expect(splitMonths(18)).toEqual({ years: 1, months: 6 });
    expect(splitMonths(3)).toEqual({ years: 0, months: 3 });
  });

  it("sends every class, and a value the API refuses when a number is unreadable", () => {
    const values = Object.fromEntries(RETENTION_CLASSES.map((k) => [k, "60"]));
    const body = policyBody({ ...values, evidence: "", note: "  " }, 3);
    expect(Object.keys(body.periods).sort()).toEqual([...RETENTION_CLASSES].sort());
    expect(body).toMatchObject({ version: 3, note: null, periods: { evidence: 0, library_version: 60 } });
    expect(policyBody(values)).not.toHaveProperty("version");
  });

  it("splits the target of a hold and counts a list", () => {
    expect(holdTarget("client:c1")).toEqual({ scope: "client", target_id: "c1" });
    expect(holdTarget("audit:a1")).toEqual({ scope: "audit", target_id: "a1" });
    expect(itemTotal({ PENDING: 1, EXCLUDED: 2, DISPOSED: 3, SKIPPED: 0, FAILED: 1 })).toBe(7);
  });

  it("has a translation for every class, status and notification", () => {
    for (const k of RETENTION_CLASSES) expect(en.Retention.classes).toHaveProperty(k);
    for (const s of LIST_STATUSES) expect(en.Retention.listStatuses).toHaveProperty(s);
    for (const s of ITEM_STATUSES) expect(en.Retention.itemStatuses).toHaveProperty(s);
    for (const k of NOTIFICATION_KINDS) expect(en.Notifications.kinds).toHaveProperty(k);
  });
});
