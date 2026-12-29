import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { AssessmentView, ControlDetail, ControlList, FrameworkDetail, ImportResult, OwnLists, PublishedFramework, ScopeFramework } from "@/lib/compliance";
import type { TeamFix } from "@/lib/client-fix";
import type { ScopeVersion } from "@/lib/types";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { FrameworkControls } = await import("@/components/compliance/framework-controls");
const { ControlView } = await import("@/components/compliance/control-view");
const { ComplianceBeforeCompletion } = await import("@/components/compliance/before-completion");
const { ComplianceOverviewView } = await import("@/components/compliance/overview");
const { OwnListsView, Preview } = await import("@/components/compliance/own-lists");
const { ScopeView, WithoutList } = await import("@/components/audits/scope-view");
const { FixSeverity } = await import("@/components/fixes/client-fix-list");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider
      locale={locale}
      messages={locale === "en" ? en : ro}
      timeZone="UTC"
      onError={(e) => {
        throw e;
      }}
    >
      {node}
    </NextIntlClientProvider>,
  );

const EVIL = "<img src=x onerror=1>";
const at = "2026-12-20T10:00:00Z";
const audit = { id: "a1", reference: "AUD-1", title: EVIL, status: "IN_PROGRESS", provider: "Audit Firm" } as const;
const list: ControlList = { id: "l1", owner: "firm", name: "DORA checklist", version: "2026.1 r1", source: EVIL, licence: "Own work", reviewed: "UNVERIFIED", completeness: "INCOMPLETE", completeness_note: { en: "No annexes." }, needs_interpretation: true };
const state = { key: "dora", name: "DORA", in_scope: true, fixed: false, lists: [list, { ...list, id: "l2", owner: "client" as const }], current: list, total: 2, assessed: 1, counts: { COMPLIANT: 1 }, no_source: 0, source_problems: 1, unassessed: null };
const row = { title: null, heading: false, parent: "G", recommended: false, status: "NOT_ASSESSED" as const, assessment_id: null, assessed_at: null, sources: 0, no_source: false, source_problem: false, documents: 0, answers: 0, shared: false };
const framework: FrameworkDetail = {
  ...state,
  controls: [
    { ...row, id: "G", heading: true, parent: null, title: { en: "Governance" } },
    { ...row, id: "G.1", title: { en: EVIL }, status: "COMPLIANT", sources: 1, source_problem: true, documents: 2, answers: 1, shared: true },
    { ...row, id: "G.2", recommended: true },
  ],
};
const made: AssessmentView = {
  id: "x1", catalog_version: "2026.1 r1", framework: "dora", framework_version: "2026.1", control_id: "G.1", applicable: true, status: "COMPLIANT", justification: EVIL, recommendation: null, evidence_refs: [], finding_refs: [], assessed_by: { id: "u1", full_name: "Ana" }, assessed_at: at, no_source: false,
  sources: [
    { kind: "document", id: "s1", label: "DOC-001", sha256: "0", problem: "withdrawn", method: null, on: null, who: null, text: null },
    { kind: "observation", id: null, label: "", sha256: null, problem: null, method: "inspection", on: "2026-12-19", who: "Data centre", text: EVIL },
  ],
};
const fix: TeamFix = {
  entry_id: "e1", shared: true, share_status: "SHARED", shared_at: at, open: true, use_retest: false,
  entry: { label: "REM-004", kind: "compliance", title: "G.1", rule_id: null, cve: null, kev: false, framework: "dora", control_id: "G.1", conclusion: "NON_COMPLIANT", cvss: null, target: "DORA", asset: null, severity: null, recommendation: "Encrypt.", status: "DECLARED_FIXED", plan: null, owner: null, due_date: null, found: [], verifications: [], updates: [{ kind: "done", body: EVIL, status: "NOTED", proposed_due_date: null, on: "2026-12-10" }], files: [], match_id: null },
};
const control: ControlDetail = { framework: { ...state, fixed: true }, id: "G.1", title: { en: "Risk framework" }, body: "Own words.", status: "COMPLIANT", can_assess: true, can_verify: true, history: [made, { ...made, id: "x0", sources: [], no_source: true }], documents: [{ share_id: "s1", label: "DOC-001", status: "REVOKED", note: null }], answers: [], related: [{ framework: "SOC 2", version: "1", control_id: "CC1", relation: "SUBSET", rationale: "Both ask for it." }], shared: fix };
const none = { evidence: [], documents: [], answers: [] };

describe("a framework in an audit", () => {
  it("shows progress, the list used and every mark, with texts escaped", () => {
    for (const locale of ["en", "ro"] as const) {
      const html = render(<FrameworkControls auditId="a1" data={framework} canAssess />, locale);
      expect(html).not.toContain("<img");
      expect(html).toContain("list-choice"); // two lists, none fixed yet
      expect(html).toContain("control=G.1");
      expect(html).toContain("not-applicable");
    }
    const html = render(<FrameworkControls auditId="a1" data={{ ...framework, fixed: true }} canAssess={false} />);
    expect(html).toContain("1 of 2 controls assessed");
    expect(html).toContain("source not valid");
    expect(html).toContain("list-fixed");
    expect(html).not.toContain("list-choice");
    expect(html).not.toContain("not-applicable");
  });
});

describe("one control", () => {
  it("shows sources with what happened to them, old conclusions and what the client did", () => {
    for (const locale of ["en", "ro"] as const) {
      const html = render(<ControlView auditId="a1" data={control} choices={none} findings={[]} />, locale);
      expect(html).not.toContain("<img");
      for (const id of ["assess-control", "known-gap", "verify-from-conclusion", "no-source", "related", "control-linked"]) expect(html).toContain(id);
    }
    const html = render(<ControlView auditId="a1" data={control} choices={none} findings={[]} />);
    expect(html).toContain("withdrawn since");
    expect(html).toContain("Record: Fixed");
    // Nothing chosen yet: nothing can be saved.
    expect(html).toMatch(/<button[^>]*type="submit"[^>]*disabled=""[^>]*>Save assessment/);
  });

  it("offers no verification without a conclusion, and no form when the audit ended", () => {
    const html = render(<ControlView auditId="a1" data={{ ...control, history: [], status: "NOT_ASSESSED", can_assess: false }} choices={null} findings={[]} />);
    expect(html).not.toContain("verify-from-conclusion");
    expect(html).not.toContain("assess-control");
    expect(html).toContain("assessments-empty");
  });

  it("names a conclusion where the other problems have a severity", () => {
    expect(render(<FixSeverity severity={null} conclusion="NON_COMPLIANT" />)).toContain(en.Reports.compliance.NON_COMPLIANT);
    expect(render(<FixSeverity severity={null} />)).toContain("Not assessed");
  });
});

describe("before completion", () => {
  it("lists what is missing and what will reach the client", () => {
    const refs = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `C.${i}`, title: null }));
    const f = { key: "dora", name: "DORA", unassessed: null, total: 14, not_assessed: refs(12), no_source: refs(1), source_problem: [], gaps: [{ id: "G.1", title: { en: EVIL }, status: "NON_COMPLIANT" as const, published: false }] };
    for (const locale of ["en", "ro"] as const) {
      const html = render(<ComplianceBeforeCompletion auditId="a1" data={[f, { ...f, key: "soc2", unassessed: "no_list", total: 0, not_assessed: [], no_source: [], gaps: [] }]} />, locale);
      expect(html).toContain("before-soc2");
      expect(html).not.toContain("<img");
    }
    expect(render(<ComplianceBeforeCompletion auditId="a1" data={[f]} />)).toContain("and 2 more");
    expect(render(<ComplianceBeforeCompletion auditId="a1" data={[{ ...f, not_assessed: [], no_source: [], gaps: [] }]} />)).toBe("");
  });
});

describe("the client's page", () => {
  const column = { audit, published_at: at, report_id: "r1", version_id: "v1" };
  const f: PublishedFramework = {
    key: "nis2", name: "NIS2", version: "2022", owner: null, other_versions: true,
    columns: [column, { ...column, audit: { ...audit, id: "a2", reference: "AUD-2" }, version_id: "v2" }],
    controls: [{ id: "21.2.a", title: { en: EVIL }, cells: [{ status: "NON_COMPLIANT", assessed_at: at, recommendation: EVIL }, null] }],
  };
  it("puts audits side by side, keeps versions apart and computes no score", () => {
    for (const locale of ["en", "ro"] as const) {
      const html = render(<ComplianceOverviewView frameworks={[f]} />, locale);
      expect(html).not.toContain("<img");
      expect(html).toContain("/app/audits/a1/reports/r1/versions/v1");
      expect(html).not.toContain("%");
    }
    const html = render(<ComplianceOverviewView frameworks={[f]} />);
    expect(html).toContain("are not compared");
    expect(html).toContain("not in this audit");
    expect(render(<ComplianceOverviewView frameworks={[]} />)).toContain("overview-empty");
  });
});

describe("own lists", () => {
  const own: OwnLists = {
    organization: { id: "o1", name: "Client SA" }, kind: "client", manage: true, offer: true, running_audits: [audit, { ...audit, id: "a2", reference: "AUD-2" }],
    lists: [{ id: "l1", framework: "acme", name: EVIL, version: "1", revision: 1, language: "en", content_class: "CLIENT_PROVIDED", publisher: "ACME", source: "javascript:alert(1)", licence: "Own", usage_rights: "Ours", status: "UNVERIFIED", completeness: "PARTIAL", completeness_note: null, controls: 3, imported_at: at, newest: true, audits: 1, offers: [{ id: "f1", audit, offered_at: at, in_use: true }] }],
  };
  it("shows offers to a client and none to a firm; a source is never a link", () => {
    for (const locale of ["en", "ro"] as const) {
      const html = render(<OwnListsView data={own} />, locale);
      expect(html).not.toContain("<img");
      expect(html).not.toContain('href="javascript');
      expect(html).toContain("list-offers");
      expect(html).toContain("list-import");
      expect(html).toContain("/api/v1/organizations/o1/compliance/catalogs/l1/export");
    }
    const firm = render(<OwnListsView data={{ ...own, kind: "provider", manage: false, lists: own.lists.map((l) => ({ ...l, offers: [] })) }} />);
    expect(firm).not.toContain("list-offers");
    expect(firm).not.toContain("list-import");
  });

  it("names every error of a file in both languages", () => {
    const seen: ImportResult = { imported: false, created: false, catalog_id: null, sha256: "0", controls: 1, headings: 0, errors: [], sample: [{ control_id: "A", parent: null, kind: "NORMATIVE", title: { en: EVIL }, body: null }], changes: { version: "1", revision: 1, added: 1, removed: 2, changed: 3 } };
    expect(render(<Preview data={seen} />)).toContain("1 added, 2 removed, 3 changed");
    expect(render(<Preview data={seen} />)).not.toContain("<img");
    const errors = Object.keys(en.Compliance.fileErrors).map((code, row) => ({ row, code, detail: EVIL }));
    for (const locale of ["en", "ro"] as const) {
      const html = render(<Preview data={{ ...seen, errors }} />, locale);
      expect(html).not.toContain("<img");
      expect(html).toContain("list-errors");
    }
    expect(render(<Preview data={{ ...seen, imported: true, created: false }} />)).toContain("already imported");
  });
});

describe("a scope with a framework nobody can assess", () => {
  const available: ScopeFramework[] = [
    { key: "nis2", name: "NIS2", owner: "platform", has_list: true },
    { key: "dora", name: "DORA", owner: null, has_list: false },
  ];
  it("warns only about what was chosen", () => {
    expect(render(<WithoutList chosen={["nis2"]} available={available} />)).toBe("");
    for (const locale of ["en", "ro"] as const) expect(render(<WithoutList chosen={["nis2", "dora"]} available={available} />, locale)).toContain("DORA");
    const version = { objectives: null, methodology: null, limitations: null, change_summary: null, frameworks: ["dora", "own_list"], systems: [], infrastructure: [], locations: [], networks: [], domains: [], cloud_services: [], exclusions: [] } as unknown as ScopeVersion;
    const html = render(<ScopeView version={version} available={available} warn />);
    expect(html).toContain("frameworks-without-list");
    expect(html).toContain("DORA, own_list");
  });
});
