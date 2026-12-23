import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { AuditTask, DocumentRequest, RemediationLifecycleView } from "@/lib/operations";

// Rendered on the server side (node): navigation is replaced by inert stubs.
vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { TaskBoard } = await import("@/components/operations/task-board");
const { RequestsPanel } = await import("@/components/operations/requests-panel");
const { RemediationLifecycle } = await import("@/components/operations/remediation-lifecycle");
const { TeamOperations } = await import("@/components/team/team-operations");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const user = { id: "11111111-1111-1111-1111-111111111111", full_name: "Ana Auditor", email: "ana@example.test" };
const task: AuditTask = {
  id: "t1",
  audit_id: "a1",
  audit_reference: "AUD-1",
  title: "Collect firewall rules",
  description: null,
  assignee: user,
  priority: "high",
  due_date: "2027-03-12",
  overdue: false,
  status: "TODO",
  status_note: null,
  client_visible: false,
  technical_evidence_id: null,
  document_request_id: null,
  version: 1,
  created_by: user,
  created_at: "2027-03-01T10:00:00Z",
  updated_at: "2027-03-01T10:00:00Z",
  completed_at: null,
  allowed_transitions: ["IN_PROGRESS", "BLOCKED"],
};
const common = { auditId: "a1", people: [user], meId: user.id, clientView: false, today: "2027-03-10" };

describe("TaskBoard", () => {
  it("shows the create button and transitions to a task manager", () => {
    const html = render(<TaskBoard {...common} tasks={[task]} canManage canWork />);
    expect(html).toContain('data-testid="task-new"');
    expect(html).toContain('data-testid="task-move"');
    expect(html).toContain("To do");
  });
  it("hides creation and transitions without rights (read-only viewer)", () => {
    const html = render(<TaskBoard {...common} tasks={[task]} canManage={false} canWork={false} />);
    expect(html).not.toContain('data-testid="task-new"');
    expect(html).not.toContain('data-testid="task-move"');
  });
  it("lets a worker move only their own task", () => {
    const other = { ...task, assignee: { ...user, id: "22222222-2222-2222-2222-222222222222" } };
    expect(render(<TaskBoard {...common} tasks={[other]} canManage={false} canWork />)).not.toContain('data-testid="task-move"');
    expect(render(<TaskBoard {...common} tasks={[task]} canManage={false} canWork />)).toContain('data-testid="task-move"');
  });
  it("renders the client empty state in Romanian", () => {
    const html = render(<TaskBoard {...common} tasks={[]} canManage={false} canWork={false} clientView />, "ro");
    expect(html).toContain("Nicio sarcină nu a fost partajată");
  });
});

const request: DocumentRequest = {
  id: "r1",
  audit_id: "a1",
  audit_reference: "AUD-1",
  label: "REQ-001",
  kind: "document",
  title: "Network diagram",
  description: null,
  due_date: "2027-03-20",
  overdue: false,
  status: "OPEN",
  assignee: null,
  match_id: null,
  response_text: '<img src=x onerror="alert(1)">',
  responded_at: null,
  responded_by: null,
  decision_note: null,
  decided_at: null,
  decided_by: null,
  version: 1,
  created_by: user,
  created_at: "2027-03-01T10:00:00Z",
  files: [
    {
      id: "f1",
      filename: "diagram.pdf",
      version: 1,
      supersedes_id: null,
      content_type: "application/pdf",
      size_bytes: 2048,
      sha256: "a".repeat(64),
      description: null,
      uploaded_by: user,
      uploaded_side: "client",
      uploaded_at: "2027-03-02T10:00:00Z",
      scan_status: "pending",
      attached_message_id: null,
    },
  ],
};

describe("RequestsPanel", () => {
  const props = { auditId: "a1", clientPeople: [], today: "2027-03-10" };
  it("offers upload and response to the client while the request is answerable", () => {
    const html = render(<RequestsPanel {...props} requests={[request]} canManage={false} canRespond />);
    expect(html).toContain('data-testid="request-upload"');
    expect(html).toContain('data-testid="request-respond"');
    expect(html).not.toContain('data-testid="request-new"');
  });
  it("closes answering once accepted and never offers a download before the scan is clean", () => {
    const html = render(<RequestsPanel {...props} requests={[{ ...request, status: "ACCEPTED" }]} canManage={false} canRespond />);
    expect(html).not.toContain('data-testid="request-upload"');
    expect(html).not.toContain("/download");
    expect(html).toContain("Scan pending");
  });
  it("escapes the client's text (no HTML injection)", () => {
    const html = render(<RequestsPanel {...props} requests={[request]} canManage canRespond={false} />);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });
  it("shows review decisions to the request manager only for responded requests", () => {
    const html = render(<RequestsPanel {...props} requests={[{ ...request, status: "CLIENT_RESPONDED" }]} canManage canRespond={false} />);
    expect(html).toContain('data-testid="request-accept"');
    expect(html).toContain('data-testid="request-reject"');
  });
});

const lifecycle: RemediationLifecycleView = {
  id: "rem1",
  match_id: "m1",
  lifecycle_status: "IMPLEMENTED",
  status: "DECLARED_FIXED",
  measure: "Patch the web server",
  owner: null,
  priority: "high",
  due_date: null,
  overdue: false,
  retest_requested_at: null,
  history: [],
};

describe("RemediationLifecycle", () => {
  it("never gives the client a way to verify; only the auditor can request a retest", () => {
    const client = render(<RemediationLifecycle auditId="a1" matchId="m1" view={lifecycle} canPlan canRequestRetest={false} />);
    expect(client).not.toContain('data-testid="remediation-request-retest"');
    expect(client).not.toContain('data-testid="remediation-plan"'); // IMPLEMENTED: no re-plan
    const auditor = render(<RemediationLifecycle auditId="a1" matchId="m1" view={lifecycle} canPlan={false} canRequestRetest />);
    expect(auditor).toContain('data-testid="remediation-request-retest"');
  });
  it("lets the client plan an open remediation", () => {
    const html = render(<RemediationLifecycle auditId="a1" matchId="m1" view={{ ...lifecycle, lifecycle_status: "OPEN" }} canPlan canRequestRetest={false} />);
    expect(html).toContain('data-testid="remediation-plan"');
  });
});

describe("TeamOperations", () => {
  const member = {
    id: "tm1",
    user,
    role: "auditor" as const,
    permissions: [],
    added_by: null,
    created_at: "2027-03-01T10:00:00Z",
    status: "suspended" as const,
    status_reason: "On leave",
    domains: ["network"],
  };
  it("shows status actions to managers and a read-only notice to clients", () => {
    const manager = render(<TeamOperations auditId="a1" members={[member]} history={[]} canManage clientView={false} />);
    expect(manager).toContain('data-testid="team-reinstate"');
    expect(manager).toContain("Suspended");
    const client = render(<TeamOperations auditId="a1" members={[member]} history={null} canManage={false} clientView />);
    expect(client).not.toContain('data-testid="team-reinstate"');
    expect(client).toContain("clients cannot change it");
  });
});
