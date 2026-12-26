import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { ClientRetention, DisposalListDetail, LegalHold, RetentionOverview, RetentionPolicy } from "@/lib/retention";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { ProviderRetention } = await import("@/components/retention/provider-retention");
const { DisposalListView } = await import("@/components/retention/disposal-list");
const { ClientRetentionView } = await import("@/components/retention/client-retention");
const { DisposedMark, HoldBadges } = await import("@/components/retention/marks");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const ana = { id: "u1", full_name: "Ana Admin", email: "ana@example.test" };
const at = "2026-12-20T10:00:00Z";
const periods = { authorization: 120, operation_file: 60, library_version: 60, vulnerability_document: 60, evidence: 60, notification: 12 };
const policy: RetentionPolicy = {
  id: "p1",
  number: 1,
  status: "APPROVED",
  periods,
  note: null,
  author: ana,
  created_at: at,
  approved_by: ana,
  approved_at: at,
  replaced_at: null,
  version: 2,
  can_approve: false,
};
const hold: LegalHold = {
  id: "h1",
  label: "HLD-001",
  scope: "audit",
  status: "ACTIVE",
  subject: "AUD-1",
  client: "Client SA",
  audit_id: "a1",
  reason: "<script>alert(1)</script> litigation",
  case_reference: "12/2026",
  placed_by: ana,
  placed_at: at,
  release_requested_by: null,
  release_requested_at: null,
  release_note: null,
  released_by: null,
  released_at: null,
  version: 1,
  can_release: false,
};
const list: DisposalListDetail = {
  id: "l1",
  label: "DSP-001",
  status: "DRAFT",
  created_at: at,
  created_by: null,
  submitted_by: null,
  submitted_at: null,
  decided_by: null,
  decided_at: null,
  decision_note: null,
  completed_at: null,
  counts: { PENDING: 1, EXCLUDED: 0, DISPOSED: 0, SKIPPED: 0, FAILED: 0 },
  version: 1,
  policy_number: 1,
  can_decide: false,
  items: [
    {
      id: "i1",
      kind: "operation_file",
      label: "<b>plan</b>.pdf",
      client: "Client SA",
      audit_id: "a1",
      audit_reference: "AUD-1",
      size_bytes: 10,
      sha256: "ab".repeat(32),
      stored_at: at,
      period_from: at,
      eligible_at: at,
      status: "PENDING",
      note: null,
      error: null,
      attempts: 0,
      disposed_at: null,
      held: false,
    },
  ],
  history: [],
};
const data: RetentionOverview = {
  organization: { id: "o1", name: "Provider SRL" },
  rules: (Object.keys(periods) as (keyof typeof periods)[]).map((kind) => ({ kind, minimum: 3, maximum: 360, example: periods[kind] })),
  minimum_days: 3650,
  approvers: 2,
  policies: [policy],
  due: [{ kind: "operation_file", eligible: 4, held: 1 }],
  holds: [hold],
  lists: [],
  clients: [{ id: "c1", name: "Client SA" }],
  audits: [{ id: "a1", reference: "AUD-1", title: "Audit", client: "Client SA" }],
};
const provider = (over: Partial<RetentionOverview> = {}) => render(<ProviderRetention data={{ ...data, ...over }} />);
const detail = (over: Partial<DisposalListDetail> = {}, locale: "en" | "ro" = "en") => render(<DisposalListView orgId="o1" list={{ ...list, ...over }} />, locale);

describe("retention components", () => {
  it("says that a single administrator can decide nothing, and what the platform minimum is", () => {
    expect(provider({ approvers: 1 })).toContain('data-testid="single-admin"');
    const html = provider();
    expect(html).not.toContain('data-testid="single-admin"');
    expect(html).toContain("at least 3650 days");
    expect(html).toContain("10 years");
    expect(html).toContain('data-testid="due-operation_file">4');
  });

  it("offers approval of a draft only to another administrator", () => {
    const draft = { ...policy, id: "p2", number: 2, status: "DRAFT" as const, approved_at: null };
    expect(provider({ policies: [{ ...draft, can_approve: true }] })).toContain('data-testid="policy-approve"');
    const own = provider({ policies: [draft] });
    expect(own).not.toContain('data-testid="policy-approve"');
    expect(own).toContain('data-testid="policy-waits"');
    // No policy in force: no list can be built.
    expect(own).not.toContain('data-testid="build-list"');
    expect(provider()).toContain('data-testid="build-list"');
    expect(provider({ lists: [list] })).not.toContain('data-testid="build-list"');
  });

  it("escapes the reason of a hold and needs a second person to lift it", () => {
    const html = provider();
    expect(html).toContain("&lt;script&gt;alert(1)");
    expect(html).toContain('data-testid="release-request"');
    const asked = { ...hold, status: "RELEASE_REQUESTED" as const, release_requested_by: ana, release_requested_at: at, release_note: "Case closed" };
    expect(provider({ holds: [asked] })).toContain('data-testid="release-waits"');
    const second = provider({ holds: [{ ...asked, can_release: true }] });
    expect(second).toContain('data-testid="release"');
    expect(second).toContain('data-testid="keep"');
  });

  it("shows only the actions of the list's state", () => {
    const draft = detail();
    expect(draft).toContain("&lt;b&gt;plan&lt;/b&gt;.pdf");
    expect(draft).toContain('data-testid="submit-list"');
    expect(draft).not.toContain('data-testid="approve-list"');
    expect(draft).not.toContain('data-testid="record"');
    expect(draft).not.toContain('data-testid="item-held"');
    expect(detail({ items: [{ ...list.items[0], held: true }] })).toContain('data-testid="item-held"');
    const waiting = detail({ status: "SUBMITTED" });
    expect(waiting).toContain('data-testid="list-waits"');
    expect(waiting).not.toContain('data-testid="approve-list"');
    expect(detail({ status: "SUBMITTED", can_decide: true })).toContain("Approve and delete 1 file");
    const done = detail({ status: "COMPLETED", items: [{ ...list.items[0], status: "SKIPPED", error: "legal_hold" }] }, "ro");
    expect(done).toContain('data-testid="record"');
    expect(done).toContain("Ștergerea a fost blocată între timp.");
    expect(done).not.toContain('data-testid="cancel-list"');
  });

  it("shows the client no reason, no internal name and no action", () => {
    const client: ClientRetention = {
      organization: { id: "c1", name: "Client SA" },
      policies: [
        { provider: { id: "o1", name: "Provider SRL" }, approved_at: at, periods },
        { provider: { id: "o2", name: "Other SRL" }, approved_at: null, periods: null },
      ],
      holds: [{ label: "HLD-001", provider: "Provider SRL", scope: "client", subject: "Client SA", audit_id: null, since: at }],
      upcoming: [{ provider: "Provider SRL", kind: "evidence", label: null, audit_id: "a1", audit_reference: "AUD-1", size_bytes: 1, eligible_at: at, held: true }],
      upcoming_total: 5,
      disposals: [{ id: "l1", label: "DSP-001", provider: "Provider SRL", approved_at: at, files: 2 }],
    };
    const html = render(<ClientRetentionView data={client} />);
    expect(html).toContain("internal file of the audit team");
    expect(html).toContain("has not approved a retention policy");
    expect(html).toContain("The first 1 are shown");
    expect(html).toContain("/retention/client/lists/l1/record?locale=en");
    expect(html).not.toContain("<form");
  });

  it("marks disposed files and audits on hold", () => {
    expect(render(<DisposedMark at={at} />, "ro")).toContain("Conținut șters la 20 dec. 2026");
    expect(render(<HoldBadges holds={[{ label: "HLD-001", scope: "audit", since: at }]} />)).toContain("On hold · HLD-001");
    expect(render(<HoldBadges holds={undefined} />)).toBe("");
  });
});
