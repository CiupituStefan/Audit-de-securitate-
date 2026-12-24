import { describe, expect, it } from "vitest";
import {
  ACCEPTABLE_FROM,
  RISK_STATUSES,
  RISK_TRANSITIONS,
  canTransition,
  effectiveLevel,
  isMonotonic,
  levelOf,
  needsApproval,
  type MethodologyDefinition,
} from "@/lib/risk";

// Same matrix and threshold as the API's starter methodology
// (app/services/risks/starter_methodology.json); the cases match tests/test_risks.py.
const d: MethodologyDefinition = {
  title: { ro: "Test", en: "Test" },
  likelihood: [1, 2, 3, 4, 5].map((value) => ({ value, label: { ro: `${value}`, en: `${value}` } })),
  impact: [1, 2, 3, 4, 5].map((value) => ({ value, label: { ro: `${value}`, en: `${value}` } })),
  matrix: [
    ["low", "low", "low", "medium", "medium"],
    ["low", "low", "medium", "medium", "high"],
    ["low", "medium", "medium", "high", "high"],
    ["medium", "medium", "high", "high", "critical"],
    ["medium", "high", "high", "critical", "critical"],
  ],
  categories: [{ key: "operational", label: { ro: "Operațional", en: "Operational" } }],
  acceptance_threshold: "medium",
};

describe("risk matrix lookup (mirrors app/core/risks.py)", () => {
  it("reads the level from the matrix, same cases as tests/test_risks.py", () => {
    expect(levelOf(d, 1, 1)).toBe("low");
    expect(levelOf(d, 5, 5)).toBe("critical");
    expect(levelOf(d, 3, 4)).toBe("high");
    expect(levelOf(d, 4, 1)).toBe("medium");
  });

  it("refuses values outside the scales", () => {
    for (const [l, i] of [[0, 1], [6, 1], [1, 0], [1, 6], [1.5, 2]]) expect(levelOf(d, l, i)).toBeNull();
  });

  it("needs the reviewer only above the threshold", () => {
    expect(d.acceptance_threshold).toBe("medium");
    expect(needsApproval(d, "low")).toBe(false);
    expect(needsApproval(d, "medium")).toBe(false);
    expect(needsApproval(d, "high")).toBe(true);
    expect(needsApproval(d, "critical")).toBe(true);
  });

  it("uses the residual level when there is one", () => {
    const r = { inherent: { likelihood: 5, impact: 5, level: "critical" as const }, residual: null };
    expect(effectiveLevel(r)).toBe("critical");
    expect(effectiveLevel({ ...r, residual: { likelihood: 2, impact: 2, level: "low" } })).toBe("low");
    expect(effectiveLevel({ inherent: null, residual: null })).toBeNull();
  });

  it("checks matrix monotonicity like the API", () => {
    expect(isMonotonic(d.matrix)).toBe(true);
    const bad = d.matrix.map((row) => [...row]);
    bad[4][4] = "low";
    expect(isMonotonic(bad)).toBe(false);
  });
});

describe("risk status rules", () => {
  it("has a terminal CLOSED and never reaches ACCEPTED by a transition", () => {
    expect(RISK_TRANSITIONS.CLOSED).toEqual([]);
    for (const s of RISK_STATUSES) expect(canTransition(s, "ACCEPTED")).toBe(false);
    expect(canTransition("IN_TREATMENT", "MONITORED")).toBe(true);
    expect(canTransition("IDENTIFIED", "TREATMENT_PLANNED")).toBe(false);
  });

  it("allows acceptance requests only from assessed, planned, in treatment or monitored", () => {
    expect([...ACCEPTABLE_FROM].sort()).toEqual(["ASSESSED", "IN_TREATMENT", "MONITORED", "TREATMENT_PLANNED"]);
  });
});
