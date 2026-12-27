import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { BeforeCompletion, ClientRiskDetail, ClientRiskList, SharedEntry } from "@/lib/client-risk";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { ClientRisksView } = await import("@/components/risks/client-risk-list");
const { ClientRiskEntry } = await import("@/components/risks/client-risk-entry");
const { BeforeCompletionList, CarriedRisks } = await import("@/components/risks/carried-risks");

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

const at = "2026-12-20T10:00:00Z";
const oana = { id: "u1", full_name: "Oana Owner", email: "oana@example.test" };
const audit = { id: "a1", reference: "AUD-1", title: "First", status: "COMPLETED", provider: "Audit Firm" } as const;
const running = { ...audit, id: "a2", reference: "AUD-2", status: "IN_PROGRESS" } as const;
const detail: ClientRiskDetail = {
  id: "e1",
  label: "CRK-001",
  title: "<img src=x onerror=1> Ransomware",
  status: "OPEN",
  level: "medium",
  assessed_at: at,
  treatment: "mitigate",
  owner: oana,
  owner_active: true,
  due_date: "2027-01-10",
  overdue: false,
  accepted_until: null,
  acceptance_expired: false,
  declared_done_at: null,
  proposal_open: true,
  merged_into: null,
  version: 3,
  description: "Files at risk",
  threat: null,
  vulnerability: null,
  consequence: null,
  existing_controls: null,
  treatment_plan: "Offline backups.",
  manage: true,
  respond: true,
  merged_into_id: null,
  same_as: [],
  owners: [oana],
  assessments: [
    { entry: "CRK-001", audit, risk_id: "r1", risk: "RSK-001", level: "critical", inherent_level: "critical", residual_level: null, outcome: "TREATMENT_PLANNED", closed_reason: null, assessed_at: at, methodology_title: { ro: "Metodologie", en: "Methodology" }, methodology_version: 1, change: null, methodology_changed: false },
    { entry: "CRK-001", audit: running, risk_id: "r2", risk: "RSK-004", level: "medium", inherent_level: "medium", residual_level: null, outcome: "ASSESSED", closed_reason: null, assessed_at: at, methodology_title: { ro: "Alta", en: "Other" }, methodology_version: 2, change: "lower", methodology_changed: true },
  ],
  updates: [{ id: "p1", kind: "due_date", body: "Supplier delay", proposed_due_date: "2027-03-01", status: "OPEN", author: oana, created_at: at, reviewed_by: null, reviewed_at: null, review_note: null }],
  shares: [{ id: "s1", audit: running, status: "SHARED", shared_by: oana, shared_at: at, ended_at: null }],
  history: [{ id: "h1", action: "create", actor: null, actor_side: "provider", from_status: null, to_status: "OPEN", note: null, details: { audit: "AUD-1" }, created_at: at }],
};
const list: ClientRiskList = {
  organization: { id: "o1", name: "Client SA" },
  manage: true,
  entries: [detail, { ...detail, id: "e2", label: "CRK-002", title: "Leak", merged_into: "CRK-001" }],
  importable: [{ audit, completed_at: at, risks: 3 }],
  running_audits: [running],
};

describe("the client's list", () => {
  it("shows open risks, the audits to bring in and sharing, with texts escaped", () => {
    for (const locale of ["en", "ro"] as const) {
      const html = render(<ClientRisksView data={list} meId="u1" />, locale);
      expect(html).toContain("client-risk-CRK-001");
      expect(html).not.toContain("client-risk-CRK-002"); // counted once
      expect(html).not.toContain("<img src=x");
      expect(html).toContain("client-risks-import");
      expect(html).toContain("client-risks-share");
      expect(html).toContain("/api/v1/organizations/o1/client-risks/record");
    }
  });

  it("offers nothing to change to a member who only reads", () => {
    const html = render(<ClientRisksView data={{ ...list, manage: false, importable: [], running_audits: [] }} meId="u9" />);
    expect(html).not.toContain("client-risks-share");
    expect(html).not.toContain('type="checkbox"');
  });
});

describe("one entry", () => {
  it("shows every level with its audit and marks another methodology", () => {
    const html = render(<ClientRiskEntry orgId="o1" risk={detail} others={[]} />);
    expect(html).toContain("different methodology");
    expect(html).toContain("lower");
    expect(html).toContain("/app/audits/a1/risks?rid=r1");
    expect(html).toContain("date-decision");
    expect(html).toContain("client-risk-edit");
    expect(html).toContain("audit team");
    expect(render(<ClientRiskEntry orgId="o1" risk={detail} others={[]} />, "ro")).toContain("echipa de audit");
  });

  it("never offers a level, and says a declaration is not verified", () => {
    const html = render(<ClientRiskEntry orgId="o1" risk={{ ...detail, status: "DECLARED_DONE", proposal_open: false, updates: [] }} others={[]} />);
    expect(html).toContain("No auditor has verified it yet");
    expect(html).not.toMatch(/<(select|input)[^>]*level/i);
    expect(html).toContain("Treatment resumed");
  });

  it("is read-only for other members and once closed", () => {
    for (const risk of [{ ...detail, manage: false, respond: false }, { ...detail, status: "CLOSED" as const, shares: [] }]) {
      const html = render(<ClientRiskEntry orgId="o1" risk={risk} others={[]} />);
      expect(html).not.toContain("<form");
      expect(html).not.toContain("Withdraw");
    }
  });
});

const shared: SharedEntry = {
  share_id: "s1",
  status: "SHARED",
  shared_at: at,
  risk_id: null,
  risk: null,
  entry: {
    ...detail,
    owner: "Oana Owner",
    assessments: [{ level: "critical", outcome: "ASSESSED", assessed_on: "2026-01-02", change: null, methodology_changed: false, audit_reference: null, methodology: null }],
    updates: [{ kind: "done", body: "Plan carried out", status: "NOTED", proposed_due_date: null, on: "2026-06-01" }],
  },
};

describe("the audit team's view", () => {
  it("shows what was shared and never names another firm", () => {
    const html = render(<CarriedRisks auditId="a2" items={[shared]} canPick running />);
    expect(html).toContain("another firm&#x27;s audit");
    expect(html).toContain("not verified");
    expect(html).toContain("pick-risk");
    expect(render(<CarriedRisks auditId="a2" items={[shared]} canPick={false} running={false} />)).not.toContain("pick-risk");
    expect(render(<CarriedRisks auditId="a2" items={[]} canPick running />)).toBe("");
  });

  it("lists what stays open before completion", () => {
    const ref = { id: "r1", label: "RSK-001", title: "Ransomware", status: "ASSESSED", level: "high", owner: null, due_date: null } as const;
    const data: BeforeCompletion = { register_shared: true, open_risks: [ref], unrated: [{ ...ref, id: "r2", level: null, status: "IDENTIFIED" }], unused: [shared] };
    const html = render(<BeforeCompletionList auditId="a2" data={data} />);
    expect(html).toContain("enter the client&#x27;s risk list");
    expect(html).toContain("not taken over");
    expect(render(<BeforeCompletionList auditId="a2" data={{ ...data, register_shared: false }} />)).toContain("do not enter its list");
    expect(render(<BeforeCompletionList auditId="a2" data={{ register_shared: true, open_risks: [], unrated: [], unused: [] }} />)).toBe("");
  });
});
