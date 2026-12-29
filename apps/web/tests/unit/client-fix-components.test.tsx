import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { ClientFixDetail, ClientFixList, FixesBeforeCompletion, TeamFix } from "@/lib/client-fix";
import type { Evidence } from "@/lib/technical";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { ClientFixesView } = await import("@/components/fixes/client-fix-list");
const { ClientFixEntry } = await import("@/components/fixes/client-fix-entry");
const { EarlierProblems, FixesBeforeCompletionList } = await import("@/components/fixes/earlier-problems");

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
const file = { id: "f1", filename: "<b>proof</b>.pdf", version: 1, supersedes_id: null, content_type: "application/pdf", size_bytes: 10, sha256: "0", description: null, uploaded_by: null, uploaded_side: "provider", uploaded_at: at, scan_status: "clean", disposed_at: null, attached_message_id: null };
const detail: ClientFixDetail = {
  id: "e1",
  label: "REM-001",
  kind: "vulnerability",
  title: "CVE-2021-41773 — http_server",
  rule_id: null,
  cve: "CVE-2021-41773",
  kev: true,
  framework: null,
  control_id: null,
  conclusion: null,
  target: "<img src=x onerror=1>",
  asset: "web",
  status: "OPEN",
  severity: "critical",
  found_at: at,
  owner: oana,
  owner_active: true,
  due_date: "2027-01-10",
  overdue: false,
  accepted_until: null,
  declared_fixed_at: null,
  verified_at: null,
  proposal_open: true,
  version: 3,
  recommendation: "Upgrade.",
  plan: "Next window.",
  cvss_now: "9.8",
  kev_since: "2026-12-10",
  manage: true,
  work: true,
  owners: [oana],
  risk: { id: "r1", label: "CRK-001", title: "Ransomware" },
  risks: [{ id: "r1", label: "CRK-001", title: "Ransomware" }],
  occurrences: [{ audit, severity: "critical", conclusion: null, priority: "P1", cvss_score: "7.5", kev_listed: false, owner_name: null, left_as: "OPEN", concluded_at: at, match_id: "m1", finding_id: null }],
  updates: [{ id: "p1", kind: "due_date", body: "Supplier delay", proposed_due_date: "2027-03-01", status: "OPEN", author: oana, created_at: at, reviewed_by: null, reviewed_at: null, review_note: null }],
  verifications: [{ id: "v1", audit: running, result: "NOT_FIXED", note: "Still 2.4.49", evidence: 1, created_at: at }],
  files: [file, { ...file, id: "f2", filename: "bad.pdf", scan_status: "infected" }],
  shares: [{ id: "s1", audit: running, status: "SHARED", shared_by: oana, shared_at: at, ended_at: null }],
  history: [{ id: "h1", action: "create", actor: null, actor_side: "provider", from_status: null, to_status: "OPEN", note: null, details: { audit: "AUD-1" }, created_at: at }],
};
const finding = { ...detail, id: "e2", label: "REM-002", kind: "finding" as const, title: "x", rule_id: "tls.cert_expired", cve: null, kev: false, severity: null };
const list: ClientFixList = {
  organization: { id: "o1", name: "Client SA" },
  manage: true,
  entries: [detail, finding, { ...detail, id: "e3", label: "REM-003", status: "VERIFIED" }],
  importable: [{ audit, completed_at: at, problems: 3 }],
  running_audits: [running],
};

describe("the client's list", () => {
  it("shows what is to fix, the audits to bring in and sharing, with texts escaped", () => {
    for (const locale of ["en", "ro"] as const) {
      const html = render(<ClientFixesView data={list} meId="u1" />, locale);
      expect(html).toContain("client-fix-REM-001");
      expect(html).not.toContain("client-fix-REM-003"); // verified
      expect(html).not.toContain("<img src=x");
      expect(html).toContain("client-fixes-import");
      expect(html).toContain("client-fixes-share");
      expect(html).toContain("/api/v1/organizations/o1/client-fixes/record");
    }
    // A finding is named by its rule in each language; an unknown severity is not "low".
    expect(render(<ClientFixesView data={list} meId="u1" />, "ro")).toContain(ro.Technical.rules.tls_cert_expired.title);
    expect(render(<ClientFixesView data={{ ...list, entries: [finding] }} meId="u1" />)).toContain("Not assessed");
  });

  it("offers nothing to change to a member who only reads", () => {
    const html = render(<ClientFixesView data={{ ...list, manage: false, importable: [], running_audits: [] }} meId="u9" />);
    expect(html).not.toContain("client-fixes-share");
    expect(html).not.toContain('type="checkbox"');
  });
});

describe("one entry", () => {
  it("shows the audits, the verifications and what changed about the CVE", () => {
    for (const locale of ["en", "ro"] as const) render(<ClientFixEntry orgId="o1" fix={detail} />, locale);
    const html = render(<ClientFixEntry orgId="o1" fix={detail} />);
    expect(html).toContain("/app/audits/a1/vulnerabilities/m1");
    expect(html).toContain("7.5 at the last audit, 9.8 now");
    expect(html).toContain("does not change by itself");
    expect(html).toContain("Not fixed");
    expect(html).toContain("date-decision");
    expect(html).toContain("client-fix-edit");
    expect(html).toContain("/files/f1/download");
    expect(html).not.toContain("/files/f2/download"); // infected
    expect(html).not.toContain("<b>proof</b>");
  });

  it("never offers a verification or a severity, and says a declaration is not verified", () => {
    const html = render(<ClientFixEntry orgId="o1" fix={{ ...detail, status: "DECLARED_FIXED", proposal_open: false, updates: [] }} />);
    expect(html).toContain("No audit team has verified it yet");
    expect(html).not.toContain("fix-verify");
    expect(html).not.toMatch(/<option value="(VERIFIED|FIXED|low|critical)"/);
    expect(html).toContain("Work resumed");
  });

  it("is read-only for other members and once verified", () => {
    for (const fix of [{ ...detail, manage: false, work: false }, { ...detail, status: "VERIFIED" as const, verified_at: at, shares: [] }]) {
      const html = render(<ClientFixEntry orgId="o1" fix={fix} />);
      expect(html).not.toContain("<form");
      expect(html).not.toContain("Withdraw");
    }
  });
});

const shared: TeamFix = {
  entry_id: "e2",
  shared: true,
  share_status: "SHARED",
  shared_at: at,
  open: true,
  use_retest: false,
  entry: {
    ...finding,
    cvss: null,
    status: "DECLARED_FIXED",
    owner: "Oana Owner",
    found: [{ severity: "high", on: "2026-01-02", audit_reference: null }],
    verifications: [{ result: "NOT_FIXED", note: null, evidence: 1, on: "2026-02-02", audit_reference: null }],
    updates: [{ kind: "done", body: "Certificate renewed", status: "NOTED", proposed_due_date: null, on: "2026-06-01" }],
    files: [{ id: "f1", filename: "team.pdf", size_bytes: 1, scan_status: "clean", side: "provider", on: "2026-06-02" }],
    match_id: null,
  },
};
const evidence = [{ id: "ev1", check_type: "tls.certificate", target: "10.0.0.1", collected_at: at }] as Evidence[];

describe("the audit team's view", () => {
  it("shows what was shared, never names another firm and asks for evidence", () => {
    const html = render(<EarlierProblems auditId="a2" items={[shared]} evidence={evidence} canVerify completed={false} />);
    expect(html).toContain("another firm&#x27;s audit");
    expect(html).toContain("Declared by the client, not verified");
    expect(html).toContain("fix-verify");
    expect(html).toContain("tls.certificate");
    expect(html).toContain("team.pdf");
    render(<EarlierProblems auditId="a2" items={[shared]} evidence={evidence} canVerify completed={false} />, "ro");
  });

  it("offers nothing without the right, after the end, or where a retest decides", () => {
    const retest = { ...shared, shared: false, share_status: null, use_retest: true, entry: { ...shared.entry, match_id: "m1" } };
    expect(render(<EarlierProblems auditId="a2" items={[shared]} evidence={evidence} canVerify={false} completed={false} />)).not.toContain("<form");
    const ended = render(<EarlierProblems auditId="a2" items={[{ ...shared, open: false, share_status: "UNUSED" }]} evidence={evidence} canVerify completed />);
    expect(ended).not.toContain("<form");
    expect(ended).not.toContain("/download");
    expect(ended).toContain("What the team saw when the audit ended");
    const html = render(<EarlierProblems auditId="a1" items={[retest]} evidence={evidence} canVerify completed />);
    expect(html).toContain("/app/audits/a1/vulnerabilities/m1");
    expect(html).not.toContain("<form");
    expect(render(<EarlierProblems auditId="a2" items={[]} evidence={[]} canVerify completed={false} />)).toContain("earlier-empty");
  });

  it("lists what goes to the client before completion", () => {
    const data: FixesBeforeCompletion = { to_fix: [{ kind: "finding", title: "x", rule_id: "tls.cert_expired", target: "10.0.0.1", severity: "high", status: "OPEN" }], unverified: [shared] };
    const html = render(<FixesBeforeCompletionList auditId="a2" data={data} />);
    expect(html).toContain("TLS certificate expired");
    expect(html).toContain("/app/audits/a2/technical/earlier");
    expect(render(<FixesBeforeCompletionList auditId="a2" data={{ to_fix: [], unverified: [] }} />)).toBe("");
  });
});
