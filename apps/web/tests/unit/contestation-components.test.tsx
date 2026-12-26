import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { ContestationDetail as Detail } from "@/lib/contestation";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { ContestationDetail } = await import("@/components/contestations/contestation-detail");
const { ContestationList } = await import("@/components/contestations/contestation-list");
const { ContestItem, ContestedBadge } = await import("@/components/contestations/contest-item");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const person = { id: "u1", full_name: "Rita Reviewer", email: "rita@example.test" };
const c: Detail = {
  id: "c1",
  audit_id: "a1",
  label: "CTS-001",
  target_kind: "finding",
  target_id: "f1",
  target_label: "Missing HSTS",
  target_status: "CONFIRMED",
  grounds: "severity",
  status: "RESPONDED",
  created_by: { id: "u2", full_name: "Carl Client", email: "carl@example.test" },
  created_at: "2026-12-20T10:00:00Z",
  response_due_on: "2026-12-30",
  decision_due_on: "2027-01-04",
  overdue: false,
  decided_at: null,
  withdrawn_at: null,
  version: 3,
  statement: "<script>alert(1)</script> internal only",
  proposed_outcome: null,
  response_extended: false,
  decision_extended: false,
  info_note: null,
  info_requested_at: null,
  info_reply: null,
  info_replied_at: null,
  response: "We keep the finding.",
  responded_at: "2026-12-21T10:00:00Z",
  decision_note: null,
  change: null,
  withdraw_note: null,
  responded_by: person,
  decided_by: null,
  response_internal_note: "Check the firewall.",
  decision_internal_note: null,
  current_status: "CONFIRMED",
  current_level: "medium",
  files: [],
  documents: [],
  history: [],
  allowed_actions: ["decide"],
  changes: ["false_positive", "out_of_scope", "severity"],
};
const detail = (over: Partial<Detail>, clientView = false, locale: "en" | "ro" = "en") =>
  render(<ContestationDetail auditId="a1" c={{ ...c, ...over }} clientView={clientView} canUseLibrary today="2026-12-26" />, locale);

describe("contestation components", () => {
  it("escapes the statement and offers the decision only when the API allows it", () => {
    const html = detail({});
    expect(html).toContain("&lt;script&gt;alert(1)");
    expect(html).not.toContain("<script>alert");
    expect(html).toContain('data-testid="decision-form"');
    expect(html).not.toContain('data-testid="respond-form"');
    const lead = detail({ allowed_actions: ["extend"] });
    expect(lead).not.toContain('data-testid="decision-form"');
    expect(lead).toContain('data-testid="cannot-decide"');
    expect(lead).toContain('data-testid="extend-form"');
  });

  it("does not offer a severity change when nothing lower exists", () => {
    expect(detail({})).toContain('value="severity"');
    expect(detail({ current_level: "info" })).not.toContain('value="severity"');
  });

  it("shows the client the team, never a person", () => {
    const html = detail({ responded_by: null, response_internal_note: null, allowed_actions: ["add_evidence", "withdraw"] }, true);
    expect(html).toContain("Audit team");
    expect(html).not.toContain("Rita Reviewer");
    expect(html).toContain('data-testid="evidence-form"');
    expect(html).toContain('data-testid="contest-library-open"');
    expect(html).toContain('data-testid="withdraw-form"');
    expect(html).not.toContain('data-testid="cannot-decide"');
  });

  it("shows the applied change of a decided contestation in Romanian", () => {
    const html = detail(
      { status: "UPHELD", decision_note: "Dovezi suficiente.", change: { kind: "severity", from: "medium", to: "low" }, allowed_actions: [], current_level: "low" },
      false,
      "ro",
    );
    expect(html).toContain("Admisă");
    expect(html).toContain("Medie → Scăzută");
  });

  it("lists open contestations before closed ones", () => {
    const html = render(<ContestationList auditId="a1" clientView={false} items={[{ ...c, id: "c0", label: "CTS-000", status: "DISMISSED" }, { ...c, overdue: true }]} />);
    expect(html.indexOf("CTS-001")).toBeLessThan(html.indexOf("CTS-000"));
    expect(html).toContain("Overdue");
    expect(html).toContain("decision due by");
    expect(render(<ContestationList auditId="a1" clientView items={[]} />)).toContain("contestations-empty");
  });

  it("links the badge to the contestation and hides it otherwise", () => {
    expect(render(<ContestedBadge auditId="a1" id="c1" label="CTS-001" />)).toContain("/app/audits/a1/contestations/c1");
    expect(render(<ContestedBadge auditId="a1" id={null} label={null} />)).toBe("");
    expect(render(<ContestItem auditId="a1" targetKind="finding" targetId="f1" />)).toContain("contest-open");
  });
});
