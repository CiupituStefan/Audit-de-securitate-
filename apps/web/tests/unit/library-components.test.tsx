import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { LibraryDocumentDetail, LibraryVersion, SharedDocument } from "@/lib/library";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { DocumentLibrary } = await import("@/components/library/document-library");
const { DocumentDetail } = await import("@/components/library/document-detail");
const { AuditDocuments } = await import("@/components/library/audit-documents");
const { LibraryPicker } = await import("@/components/library/library-picker");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const owner = { id: "u1", full_name: "Olga Owner", email: "olga@example.test" };
const version: LibraryVersion = {
  id: "v1",
  number: 1,
  filename: "policy.pdf",
  content_type: "application/pdf",
  size_bytes: 2048,
  sha256: "b".repeat(64),
  note: null,
  uploaded_by: owner,
  uploaded_at: "2026-12-01T10:00:00Z",
  scan_status: "clean",
};
const doc: LibraryDocumentDetail = {
  id: "d1",
  organization_id: "o1",
  reference: "DOC-001",
  title: "<script>alert(1)</script> policy",
  description: null,
  doc_type: "policy",
  classification: "restricted",
  owner,
  tags: ["iso"],
  review_date: "2026-12-30",
  expiry_date: "2027-06-01",
  review_due: true,
  expiring: false,
  status: "ACTIVE",
  version: 3,
  current_version: version,
  latest_version_number: 1,
  open_shares: 1,
  created_by: owner,
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
  versions: [version],
  shares: [
    {
      id: "s1",
      audit_id: "a1",
      audit_reference: "AUD-2026-001",
      version_number: 1,
      status: "PENDING_APPROVAL",
      origin: "library",
      note: null,
      requested_by: owner,
      requested_at: "2026-12-02T10:00:00Z",
      decided_by: null,
      decided_at: null,
      decision_note: null,
      shared_at: null,
      revoked_at: null,
      revoke_note: null,
      version: 1,
      can_decide: true,
      can_revoke: true,
    },
  ],
  can_share: true,
  can_edit: true,
};
const shared: SharedDocument = {
  id: "s1",
  document_id: "d1",
  reference: "DOC-001",
  title: "<img src=x onerror=alert(1)>",
  description: null,
  doc_type: "policy",
  classification: "restricted",
  expiry_date: "2026-01-01",
  expired: true,
  version,
  status: "ACTIVE",
  origin: "request",
  shared_at: "2026-12-02T10:00:00Z",
  requested_at: "2026-12-02T10:00:00Z",
  revoked_at: null,
  revoke_note: null,
  decision_note: null,
  reviews: [
    { id: "r1", status: "outdated", note: "Dated 2019", internal_note: "Ask again", reviewed_by: owner, reviewed_at: "2026-12-03T10:00:00Z" },
  ],
  latest_review: { id: "r1", status: "outdated", note: "Dated 2019", internal_note: "Ask again", reviewed_by: owner, reviewed_at: "2026-12-03T10:00:00Z" },
  links: [
    { id: "l1", kind: "compliance", target_id: null, framework: "iso_27001", control_id: "A.5.15", label: "iso_27001 A.5.15", note: null, added_by: owner, added_at: "2026-12-03T10:00:00Z" },
  ],
  risk_sources: [],
  can_download: false,
};
const targets = { findings: [], vulnerabilities: [], risks: [{ id: "k1", label: "RSK-001 — Access" }], frameworks: ["iso_27001"] };

describe("document library components", () => {
  it("lists documents with escaped titles, badges and the pending approvals", () => {
    const html = render(
      <DocumentLibrary
        documents={[doc]}
        orgs={[{ id: "o1", name: "Acme" }]}
        orgId="o1"
        approvals={[{ share: doc.shares[0]!, document_id: "d1", reference: "DOC-001", title: "Keys" }]}
        today="2026-12-25"
        includeArchived={false}
      />,
    );
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("Restricted");
    expect(html).toContain("Review on");
    expect(html).toContain('data-testid="pending-approvals"');
    expect(render(<DocumentLibrary documents={[]} orgs={[{ id: "o1", name: "A" }]} orgId="o1" approvals={[]} today="2026-12-25" includeArchived />)).toContain(
      'data-testid="library-empty"',
    );
  });

  it("detail shows immutable versions with hash, four-eyes hints and decision controls", () => {
    const html = render(<DocumentDetail doc={doc} audits={[{ id: "a1", reference: "AUD-2026-001", title: "Audit", status: "IN_PROGRESS" }]} people={[owner]} history={[]} today="2026-12-25" />, "ro");
    expect(html).toContain("SHA-256 " + "b".repeat(64));
    expect(html).toContain("Așteaptă aprobarea");
    expect(html).toContain('data-testid="share-approve"');
    expect(html).toContain('data-testid="share-revoke"');
    expect(html).toContain("un al doilea administrator");
    expect(html).toContain("/api/v1/library/documents/d1/versions/v1/download");
  });

  it("audit tab: provider sees reviews, internal notes and links but no download for restricted", () => {
    const html = render(<AuditDocuments auditId="a1" documents={[shared]} clientView={false} canReview canLinkRisks targets={targets} />);
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("Outdated");
    expect(html).toContain("internal: Ask again");
    expect(html).toContain("iso_27001 A.5.15");
    expect(html).toContain("only the lead auditor and the reviewers");
    expect(html).not.toContain('data-testid="audit-doc-download"');
    expect(html).toContain("never sets a compliance status");
    expect(html).toContain('data-testid="review-submit"');
  });

  it("audit tab: the client view has no review or link controls", () => {
    const html = render(<AuditDocuments auditId="a1" documents={[{ ...shared, links: [], reviews: [], latest_review: null, can_download: true }]} clientView canReview={false} canLinkRisks={false} targets={targets} />);
    expect(html).not.toContain('data-testid="review-submit"');
    expect(html).not.toContain('data-testid="link-submit"');
    expect(html).toContain('data-testid="audit-doc-download"');
    expect(render(<AuditDocuments auditId="a1" documents={[]} clientView canReview={false} canLinkRisks={false} targets={targets} />)).toContain("audit-docs-empty");
  });

  it("picker starts closed", () => {
    const html = render(<LibraryPicker auditId="a1" path="/audits/a1/requests/r1/files/from-library" onDone={() => undefined} testId="pick" />);
    expect(html).toContain('data-testid="pick-open"');
    expect(html).toContain("Choose from library");
  });
});
