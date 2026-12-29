import { describe, expect, it } from "vitest";
import { controlHref, controlTitle, frameworkHref, listMemberships, matches, needsRecommendation, needsSource, visibleControls, type ControlRow } from "@/lib/compliance";
import { COMPLIANCE_STATUSES } from "@/lib/reports";

const row = (id: string, over: Partial<ControlRow> = {}): ControlRow => ({
  id,
  title: null,
  heading: false,
  parent: null,
  recommended: false,
  status: "NOT_ASSESSED",
  assessment_id: null,
  assessed_at: null,
  sources: 0,
  no_source: false,
  source_problem: false,
  documents: 0,
  answers: 0,
  shared: false,
  ...over,
});

const all = [
  row("G", { heading: true, title: { ro: "Guvernanță", en: "Governance" } }),
  row("G.1", { parent: "G", title: { en: "Risk framework" }, status: "NON_COMPLIANT", shared: true }),
  row("G.2", { parent: "G", documents: 1 }),
  row("H", { heading: true }),
  row("H.1", { parent: "H", status: "COMPLIANT", no_source: true }),
];

describe("rules of a conclusion", () => {
  it("follows the API: compliant needs a source, a gap needs a recommendation", () => {
    expect(COMPLIANCE_STATUSES.filter(needsSource)).toEqual(["COMPLIANT", "PARTIALLY_COMPLIANT"]);
    expect(COMPLIANCE_STATUSES.filter(needsRecommendation)).toEqual(["PARTIALLY_COMPLIANT", "NON_COMPLIANT"]);
  });
});

describe("the page of a framework", () => {
  it("shows the matching controls under their headings", () => {
    const ids = (f: Parameters<typeof visibleControls>[1], q = "") => visibleControls(all, f, q, "en").map((c) => c.id);
    expect(ids("all")).toEqual(["G", "G.1", "G.2", "H", "H.1"]);
    expect(ids("gaps")).toEqual(["G", "G.1"]);
    expect(ids("to_do")).toEqual(["G", "G.2"]);
    expect(ids("linked")).toEqual(["G", "G.2"]);
    expect(ids("no_source")).toEqual(["H", "H.1"]);
    expect(ids("shared")).toEqual(["G", "G.1"]);
    expect(ids("source_problem")).toEqual([]);
    expect(ids("all", " RISK ")).toEqual(["G", "G.1"]);
    expect(ids("all", "governance")).toEqual([]); // headings are not controls
  });

  it("does not hang on a broken hierarchy", () => {
    expect(visibleControls([row("A", { parent: "B" }), row("B", { parent: "A" })], "all", "", "en")).toHaveLength(2);
  });

  it("counts a problem of a source apart from a missing one", () => {
    const c = row("X", { status: "COMPLIANT", sources: 1, source_problem: true });
    expect([matches(c, "source_problem"), matches(c, "no_source")]).toEqual([true, false]);
  });

  it("falls back to the other language, then to the identifier", () => {
    expect(controlTitle(all[1], "ro")).toBe("G.1 — Risk framework");
    expect(controlTitle(all[0], "ro")).toBe("G — Guvernanță");
    expect(controlTitle(all[2], "ro")).toBe("G.2");
  });

  it("escapes identifiers in addresses", () => {
    expect(controlHref("a1", "owasp_top10", "A01:2021 & x")).toBe("/app/audits/a1/reports/compliance/control?framework=owasp_top10&control=A01%3A2021+%26+x");
    expect(frameworkHref("a1", "dora", "l1")).toContain("list=l1");
  });
});

describe("who manages lists", () => {
  it("is the administrator of either side", () => {
    const m = (organization_kind: string, role: string) => ({ organization_kind, role });
    const mine = [m("provider", "org_admin"), m("provider", "lead_auditor"), m("client", "client_admin"), m("client", "client_user"), m("client", "org_admin")];
    expect(listMemberships(mine)).toEqual([mine[0], mine[2]]);
  });
});
