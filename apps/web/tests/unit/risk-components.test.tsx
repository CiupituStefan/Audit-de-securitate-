import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { MethodologyDefinition, MethodologyVersion, RiskDetail, RiskRegister } from "@/lib/risk";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { AuditRisks } = await import("@/components/risks/audit-risks");
const { MethodologyEditor } = await import("@/components/risks/methodology-editor");
const { MethodologyLibrary } = await import("@/components/risks/methodology-library");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const scale = [1, 2, 3].map((value) => ({ value, label: { ro: `Nivel ${value}`, en: `Level ${value}` } }));
const defn: MethodologyDefinition = {
  title: { ro: "Metodologie", en: "Methodology" },
  likelihood: scale,
  impact: scale,
  matrix: [
    ["low", "low", "medium"],
    ["low", "medium", "high"],
    ["medium", "high", "critical"],
  ],
  categories: [{ key: "operational", label: { ro: "Operațional", en: "Operational" } }],
  acceptance_threshold: "medium",
};
const mv: MethodologyVersion = {
  id: "v1",
  methodology_id: "m1",
  number: 1,
  status: "PUBLISHED",
  revision: 2,
  definition: defn,
  definition_sha256: "a".repeat(64),
  published_at: "2026-12-01T10:00:00Z",
  published_by: null,
  retired_at: null,
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
};
const owner = { id: "u-owner", full_name: "Olga Owner", email: "olga@example.test" };
const risk: RiskDetail = {
  id: "r1",
  number: 1,
  label: "RSK-001",
  title: "<script>alert(1)</script> ransomware",
  description: "<img src=x onerror=alert(1)>",
  threat: null,
  vulnerability: null,
  consequence: null,
  categories: ["operational"],
  asset_ids: [],
  existing_controls: null,
  control_refs: [],
  inherent: { likelihood: 3, impact: 3, level: "critical" },
  residual: null,
  treatment: "mitigate",
  treatment_plan: "Offline backups",
  owner,
  due_date: "2027-01-31",
  status: "IN_TREATMENT",
  closed_reason: null,
  version: 4,
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
  sources: [],
  pending_acceptance: null,
  open_proposals: 0,
  ratings: [],
  acceptances: [],
  updates: [],
};
const register: RiskRegister = {
  id: "reg1",
  status: "SHARED",
  version: 2,
  shared_at: "2026-12-02T10:00:00Z",
  methodology_version: mv,
  methodology_name: "Firm methodology",
  maps: {
    inherent: defn.matrix.map((row, i) => row.map((level, j) => ({ level, count: i === 2 && j === 2 ? 1 : 0 }))),
    residual: defn.matrix.map((row) => row.map((level) => ({ level, count: 0 }))),
  },
  counts: { low: 0, medium: 0, high: 0, critical: 1 },
  risks: [risk],
};
const base = {
  auditId: "a1",
  register,
  selected: risk,
  versions: [],
  suggestions: [],
  history: [],
  clientPeople: [],
  today: "2026-12-24",
};

describe("AuditRisks", () => {
  it("escapes risk text and shows the level read from the server", () => {
    const html = render(<AuditRisks {...base} canManage canApprove={false} canRespond={false} clientView={false} meId="lead" />);
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain('data-level="critical"');
    expect(html).toContain('data-testid="rate-submit"');
    expect(html).toContain('data-cell="3-3"');
  });

  it("gives the client no internal controls; the owner may ask for acceptance", () => {
    const client = render(<AuditRisks {...base} canManage={false} canApprove={false} canRespond clientView meId="someone" />, "ro");
    expect(client).not.toContain('data-testid="rate-submit"');
    expect(client).not.toContain('data-testid="risk-edit"');
    expect(client).not.toContain('data-testid="register-share"');
    expect(client).not.toContain('data-testid="accept-request"');
    expect(client).toContain("Partajat cu clientul");
    const asOwner = render(<AuditRisks {...base} canManage={false} canApprove={false} canRespond clientView meId={owner.id} />);
    expect(asOwner).toContain('data-testid="accept-request"');
    expect(asOwner).toContain("independent reviewer");
  });

  it("shows the reviewer decision only to a reviewer with a pending acceptance", () => {
    const pending = {
      ...risk,
      pending_acceptance: {
        id: "acc1",
        level: "critical" as const,
        requires_approval: true,
        justification: "Too costly",
        review_until: null,
        status: "PENDING" as const,
        requested_by: owner,
        requested_at: "2026-12-03T10:00:00Z",
        decided_by: null,
        decided_at: null,
        decision_note: null,
      },
    };
    const props = { ...base, selected: { ...pending, acceptances: [pending.pending_acceptance] } };
    expect(render(<AuditRisks {...props} canManage canApprove={false} canRespond={false} clientView={false} meId="lead" />)).not.toContain(
      'data-testid="accept-decision"',
    );
    expect(render(<AuditRisks {...props} canManage={false} canApprove canRespond={false} clientView={false} meId="rev" />)).toContain(
      'data-testid="accept-decision"',
    );
  });

  it("asks to create a register when there is none", () => {
    const html = render(<AuditRisks {...base} register={null} selected={null} canManage canApprove={false} canRespond={false} clientView={false} meId="lead" />);
    expect(html).toContain("/app/risk-methodologies");
  });
});

describe("Methodology editor and library", () => {
  it("is read-only once published", () => {
    const m = { id: "m1", organization_id: "o1", name: "Firm", archived: false, created_by: null, created_at: mv.created_at, versions: [] };
    const html = render(<MethodologyEditor methodology={m} version={mv} />);
    expect(html).not.toContain('data-testid="methodology-save"');
    expect(html).toContain('data-testid="methodology-new-version"');
    const draft = render(<MethodologyEditor methodology={m} version={{ ...mv, status: "DRAFT", definition_sha256: null }} />, "ro");
    expect(draft).toContain('data-testid="methodology-publish"');
  });

  it("lists methodologies with their versions", () => {
    const list = [
      {
        id: "m1",
        organization_id: "o1",
        name: "Firm <b>",
        archived: false,
        created_by: null,
        created_at: mv.created_at,
        versions: [{ id: "v1", number: 1, status: "PUBLISHED" as const, title: defn.title, published_at: mv.published_at }],
      },
    ];
    const html = render(<MethodologyLibrary methodologies={list} orgs={[{ id: "o1", name: "Firm" }]} />);
    expect(html).toContain("Firm &lt;b&gt;");
    expect(html).toContain("v1");
  });
});
