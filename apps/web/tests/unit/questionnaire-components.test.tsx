import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { Answer, Definition, QuestionnaireDetail, QuestionnaireTemplate, TemplateVersion } from "@/lib/questionnaire";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { AuditQuestionnaires } = await import("@/components/questionnaires/audit-questionnaires");
const { TemplateEditor } = await import("@/components/questionnaires/template-editor");
const { TemplateLibrary } = await import("@/components/questionnaires/template-library");
const { LinkedAnswers } = await import("@/components/questionnaires/linked-answers");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const user = { id: "u1", full_name: "Cora Client", email: "cora@example.test" };
const definition: Definition = {
  title: { ro: "Chestionar", en: "Questionnaire" },
  sections: [
    {
      key: "s1",
      title: { ro: "Acces", en: "Access" },
      questions: [
        { key: "policy", type: "yes_no_na", text: { ro: "Politică?", en: "Policy?" }, required: true, controls: [{ framework: "iso_27001", control_id: "A.5.15" }] },
        { key: "doc", type: "file", text: { ro: "Document", en: "Document" }, required: true, condition: { q: "policy", op: "eq", value: "yes" } },
        { key: "contact", type: "short_text", text: { ro: "Contact", en: "Contact" }, required: false },
        { key: "scope", type: "multi_choice", text: { ro: "MFA", en: "MFA" }, options: [
          { key: "a", label: { ro: "A", en: "A" } },
          { key: "b", label: { ro: "B", en: "B" } },
        ] },
      ],
    },
  ],
};
const answer = (key: string, value: unknown, extra: Partial<Answer> = {}): Answer => ({
  question_key: key,
  visible: true,
  answered: value !== null,
  value,
  version: value === null ? 0 : 1,
  answered_by: value === null ? null : user,
  answered_at: null,
  review_status: null,
  review_note: null,
  reviewed_by: null,
  reviewed_at: null,
  request_id: null,
  files: [],
  ...extra,
});
const detail = (status: QuestionnaireDetail["status"], answers: Answer[]): QuestionnaireDetail => ({
  id: "q1",
  number: 1,
  label: "QST-001",
  title: definition.title,
  template_version_id: "v1",
  template_version_number: 1,
  status,
  due_date: "2027-03-12",
  overdue: false,
  assignee: null,
  version: 2,
  questions: 4,
  answered: 1,
  to_review: 1,
  clarifications: 0,
  sent_at: null,
  submitted_at: null,
  completed_at: null,
  created_at: "2027-03-01T10:00:00Z",
  instructions: "Please answer.",
  return_note: status === "RETURNED" ? "Clarify the contact." : null,
  definition,
  definition_sha256: "a".repeat(64),
  missing_required: [],
  answers,
});
const common = { auditId: "a1", versions: [], clientPeople: [user], today: "2027-03-10" };

describe("AuditQuestionnaires", () => {
  it("lets the client answer; conditional questions follow the answers; text stays text", () => {
    const q = detail("IN_PROGRESS", [answer("policy", "no"), answer("contact", "<b>x</b>"), answer("doc", null), answer("scope", null)]);
    const html = render(<AuditQuestionnaires {...common} items={[q]} selected={q} canManage={false} canAnswer clientView />);
    expect(html).toContain('data-testid="questionnaire-submit"');
    expect(html).toContain('data-testid="answer-policy-yes"');
    expect(html).not.toContain('data-testid="question-doc"'); // hidden: policy is "no"
    expect(html).not.toContain("<b>x</b>");
    expect(html).not.toContain("iso_27001"); // controls are not shown to the client
    expect(html).toContain("Your answers help the audit team");
  });
  it("shows the file question once its condition holds, with uploads", () => {
    const q = detail("SENT", [answer("policy", "yes"), answer("doc", null), answer("contact", null), answer("scope", ["a"])]);
    const html = render(<AuditQuestionnaires {...common} items={[q]} selected={q} canManage={false} canAnswer clientView />, "ro");
    expect(html).toContain('data-testid="question-doc"');
    expect(html).toContain('data-testid="answer-doc-upload"');
    expect(html).toContain("Trimis");
  });
  it("gives the auditor review controls, return and completion on a submitted questionnaire", () => {
    const files = [{ id: "f1", filename: "p.pdf", version: 1, size_bytes: 10, sha256: "b".repeat(64), scan_status: "clean", uploaded_by: user, uploaded_at: "2027-03-02T00:00:00Z" }];
    const q = detail("SUBMITTED", [answer("policy", "yes", { review_status: "ACCEPTED" }), answer("doc", null, { answered: true, version: 1, files }), answer("contact", "Dan"), answer("scope", null)]);
    const html = render(<AuditQuestionnaires {...common} items={[q]} selected={q} canManage canAnswer={false} clientView={false} />);
    expect(html).toContain('data-testid="review-contact"');
    expect(html).toContain('data-testid="questionnaire-complete"');
    expect(html).toContain('data-testid="questionnaire-return"');
    expect(html).toContain("iso_27001 A.5.15");
    expect(html).toContain("/files/f1/download");
    expect(html).not.toContain('data-testid="questionnaire-submit"');
  });
  it("shows the return note and the clarification to the client", () => {
    const q = detail("RETURNED", [answer("policy", "yes"), answer("doc", null), answer("contact", "Dan", { review_status: "CLARIFICATION_NEEDED", review_note: "Add a deputy." }), answer("scope", null)]);
    const html = render(<AuditQuestionnaires {...common} items={[q]} selected={q} canManage={false} canAnswer clientView />);
    expect(html).toContain("Clarify the contact.");
    expect(html).toContain("Add a deputy.");
    expect(html).toContain("Clarification needed");
  });
  it("lists without detail and offers creation to a manager", () => {
    const q = detail("DRAFT", []);
    const html = render(<AuditQuestionnaires {...common} items={[q]} selected={null} canManage canAnswer={false} clientView={false} />);
    expect(html).toContain('data-testid="questionnaire-new"');
    expect(html).toContain("QST-001");
    expect(render(<AuditQuestionnaires {...common} items={[]} selected={null} canManage={false} canAnswer={false} clientView />)).toContain('data-testid="questionnaires-empty"');
  });
});

const template: QuestionnaireTemplate = {
  id: "t1",
  organization_id: "o1",
  name: "Baseline",
  archived: false,
  created_by: user,
  created_at: "2027-03-01T10:00:00Z",
  versions: [{ id: "v1", number: 1, status: "DRAFT", title: definition.title, questions: 4, published_at: null }],
};
const version = (status: TemplateVersion["status"]): TemplateVersion => ({
  id: "v1",
  template_id: "t1",
  number: 1,
  status,
  revision: 1,
  definition,
  definition_sha256: status === "DRAFT" ? null : "c".repeat(64),
  published_at: null,
  published_by: null,
  retired_at: null,
  created_at: "2027-03-01T10:00:00Z",
  updated_at: "2027-03-01T10:00:00Z",
});
const frameworks = [
  { key: "iso_27001", name: "ISO/IEC 27001", version: "2022", source: "x", completeness: "COMPLETE" as const, completeness_note: { ro: "", en: "" }, requires_human_interpretation: false, controls: [{ id: "A.5.15", title: { ro: "Acces", en: "Access" } }] },
];

describe("TemplateEditor and library", () => {
  it("edits a draft: publish, add section and question, condition editor", () => {
    const html = render(<TemplateEditor template={template} version={version("DRAFT")} frameworks={frameworks} />);
    expect(html).toContain('data-testid="template-publish"');
    expect(html).toContain('data-testid="template-add-section"');
    expect(html).toContain('data-testid="add-question-s1"');
    expect(html).toContain('data-testid="condition-doc-question"');
    expect(html).toContain("ISO/IEC 27001");
  });
  it("freezes a published version and offers a new version", () => {
    const tpl = { ...template, versions: [{ ...template.versions[0], status: "PUBLISHED" as const }] };
    const html = render(<TemplateEditor template={tpl} version={version("PUBLISHED")} frameworks={frameworks} />, "ro");
    expect(html).not.toContain('data-testid="template-publish"');
    expect(html).toContain('data-testid="template-new-version"');
    expect(html).toContain('data-testid="template-retire"');
    expect(html).toContain("nu mai poate fi modificată");
  });
  it("lists templates and offers creation", () => {
    const html = render(<TemplateLibrary templates={[template]} orgs={[{ id: "o1", name: "Firm" }]} />);
    expect(html).toContain('data-testid="template-new"');
    expect(html).toContain("Baseline");
    expect(render(<TemplateLibrary templates={[]} orgs={[]} />)).toContain('data-testid="templates-empty"');
  });
  it("shows linked controls or an empty state", () => {
    expect(render(<LinkedAnswers auditId="a1" counts={[]} />)).toContain('data-testid="linked-empty"');
    expect(render(<LinkedAnswers auditId="a1" counts={[{ framework: "iso_27001", control_id: "A.5.15", answers: 2 }]} />)).toContain("iso_27001 A.5.15 (2 answers)");
  });
});
