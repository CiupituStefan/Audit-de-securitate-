import { describe, expect, it } from "vitest";
import en from "@/messages/en.json";
import { CONTEST_STATUSES, GROUNDS, decisionBody, dueDate, lowerPriorities, lowerSeverities, targetHref, validateDecision, type DecisionInput } from "@/lib/contestation";
import { NOTIFICATION_KINDS } from "@/lib/types";

const input: DecisionInput = {
  outcome: "UPHELD",
  note: "Evidence reviewed and accepted.",
  internalNote: " ",
  kind: "severity",
  severity: "low",
  priority: "",
  controls: "",
  responsibleName: "",
  responsibleEmail: "",
  startsOn: "2026-12-26",
  expiresOn: "2027-03-26",
};

describe("contestation helpers", () => {
  it("names the date somebody must act by", () => {
    const c = { response_due_on: "2027-01-05", decision_due_on: "2027-01-10" };
    expect(dueDate({ ...c, status: "OPEN" })).toBe("2027-01-05");
    expect(dueDate({ ...c, status: "MORE_INFO" })).toBe("2027-01-05");
    expect(dueDate({ ...c, status: "RESPONDED" })).toBe("2027-01-10");
    expect(dueDate({ ...c, status: "DISMISSED" })).toBeNull();
  });

  it("offers only lower levels", () => {
    expect(lowerSeverities("high")).toEqual(["medium", "low", "info"]);
    expect(lowerSeverities("info")).toEqual([]);
    expect(lowerSeverities(null)).toEqual([]);
    expect(lowerPriorities("P2")).toEqual(["P3", "P4"]);
    expect(lowerPriorities("P4")).toEqual([]);
    expect(lowerPriorities("UNSET")).toEqual(["P1", "P2", "P3", "P4"]);
    expect(lowerPriorities(null)).toEqual([]);
  });

  it("requires a reason, and a complete change when upheld", () => {
    expect(validateDecision(input)).toEqual({});
    expect(validateDecision({ ...input, note: "short" })).toEqual({ note: true });
    expect(validateDecision({ ...input, kind: "" })).toEqual({ kind: true });
    expect(validateDecision({ ...input, severity: "" })).toEqual({ severity: true });
    expect(validateDecision({ ...input, kind: "priority" })).toEqual({ priority: true });
    expect(validateDecision({ ...input, kind: "exception", expiresOn: "2026-12-01" })).toEqual({ controls: true, responsibleName: true, dates: true });
    expect(validateDecision({ ...input, outcome: "DISMISSED", kind: "" })).toEqual({});
  });

  it("sends only what the change needs, and no change when dismissed", () => {
    expect(decisionBody(4, input)).toEqual({
      version: 4,
      outcome: "UPHELD",
      note: input.note,
      internal_note: null,
      change: { kind: "severity", severity: "low" },
    });
    expect(decisionBody(4, { ...input, outcome: "DISMISSED" })).not.toHaveProperty("change");
    expect(decisionBody(4, { ...input, kind: "false_positive" }).change).toEqual({ kind: "false_positive" });
    expect(decisionBody(1, { ...input, kind: "exception", controls: "Network isolation ", responsibleName: "Ana" }).change).toEqual({
      kind: "exception",
      exception: {
        compensating_controls: "Network isolation",
        responsible_name: "Ana",
        responsible_email: null,
        starts_on: "2026-12-26",
        expires_on: "2027-03-26",
      },
    });
  });

  it("links to the contested item", () => {
    expect(targetHref("a", { target_kind: "finding", target_id: "f" })).toBe("/app/audits/a/technical/findings#finding-f");
    expect(targetHref("a", { target_kind: "vulnerability", target_id: "m" })).toBe("/app/audits/a/vulnerabilities/m");
  });

  it("has a translation for every status, reason and notification", () => {
    for (const s of CONTEST_STATUSES) expect(en.Contestations.statuses).toHaveProperty(s);
    for (const g of GROUNDS) expect(en.Contestations.grounds).toHaveProperty(g);
    for (const k of NOTIFICATION_KINDS) expect(en.Notifications.kinds).toHaveProperty(k);
  });
});
