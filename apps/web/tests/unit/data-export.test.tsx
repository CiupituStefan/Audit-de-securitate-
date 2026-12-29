import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import {
  ENDING_STEPS,
  endingSteps,
  errorKey,
  EXPORT_ERRORS,
  EXPORT_EVENTS,
  exportMemberships,
  EXPORT_STATUSES,
  working,
  type DataExport,
  type DataExports,
  type Ending,
} from "@/lib/data-export";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { DataExportView } = await import("@/components/data-export/data-export");
const { EndingView } = await import("@/components/admin/ending");
const { OrgActiveToggle } = await import("@/components/admin/admin-actions");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const at = "2026-12-27T10:00:00Z";
const ana = { id: "u1", full_name: "<b>Ana</b>", email: "ana@example.test" };
const one = (over: Partial<DataExport> = {}): DataExport => ({
  id: "e1",
  status: "READY",
  lang: "en",
  progress: 100,
  requested_at: at,
  requested_by: ana,
  snapshot_at: at,
  ready_at: at,
  expires_at: "2027-01-03T10:00:00Z",
  ended_at: null,
  error_code: null,
  size_bytes: 3_000_000,
  records: 21,
  files_included: 2,
  files_left_out: 0,
  parts: [{ number: 1, size_bytes: 3_000_000, sha256: "ab".repeat(32) }],
  events: [{ kind: "downloaded", occurred_at: at, actor: ana, part: 1 }],
  ...over,
});
const view = (exports: DataExport[], over: Partial<DataExports> = {}, hasPassword = true, locale: "en" | "ro" = "en") =>
  render(<DataExportView orgId="o1" initial={{ exports, kept_days: 7, access_ends_on: null, ...over }} hasPassword={hasPassword} />, locale);

describe("our data", () => {
  it("is for the administrators of client organisations", () => {
    const m = (organization_kind: string, role: string) => ({ organization_kind, role });
    const all = [m("client", "client_admin"), m("client", "org_admin"), m("client", "client_user"), m("client", "viewer"), m("provider", "org_admin"), m("provider", "lead_auditor")];
    expect(exportMemberships(all)).toEqual(all.slice(0, 2));
  });

  it("has a text for every state, step and failure, in both languages", () => {
    for (const messages of [ro, en]) {
      expect(Object.keys(messages.DataExport.statuses).sort()).toEqual([...EXPORT_STATUSES].sort());
      expect(Object.keys(messages.DataExport.events).sort()).toEqual([...EXPORT_EVENTS].sort());
      expect(Object.keys(messages.DataExport.failures).sort()).toEqual([...EXPORT_ERRORS].sort());
      expect(Object.keys(messages.Ending.steps).sort()).toEqual([...ENDING_STEPS].sort());
      expect(Object.keys(messages.Ending.help).sort()).toEqual([...ENDING_STEPS].sort());
    }
    expect(errorKey("something new")).toBe("internal_error");
    expect(errorKey("too_large")).toBe("too_large");
    expect(EXPORT_STATUSES.filter((status) => working({ status }))).toEqual(["QUEUED", "RUNNING"]);
  });

  it("offers a ready copy with its sum, and says that nothing is missing", () => {
    const html = view([one()]);
    expect(html).toContain('href="/api/v1/organizations/o1/data-export/e1/parts/1"');
    expect(html).toContain("ab".repeat(32));
    expect(html).toContain("21 records, 2 files.");
    expect(html).toContain("No file is missing.");
    expect(html).toContain("When the new copy is ready, the one you have now is deleted.");
    expect(html).toContain("&lt;b&gt;Ana&lt;/b&gt;");
    expect(html).not.toContain("export-history");
  });

  it("names what was left out and how the parts go together", () => {
    const parts = [1, 2].map((number) => ({ number, size_bytes: 900, sha256: "cd".repeat(32) }));
    const html = view([one({ files_left_out: 1, records: 1, files_included: 20, parts })], {}, true, "ro");
    expect(html).toContain("O înregistrare, 20 de fișiere.");
    expect(html).toContain("Un fișier nu a putut fi inclus");
    expect(html).toContain("Descarcă partea 2 din 2");
    expect(html).toContain("dezarhivați-le în același dosar");
  });

  it("shows the progress, does not ask twice, and keeps the copy that is there", () => {
    const html = view([one({ id: "e2", status: "RUNNING", progress: 40, parts: [], events: [] }), one()]);
    expect(html).toMatch(/<progress[^>]*value="40"/);
    expect(html).toContain("A copy is being prepared. You can ask");
    expect(html).not.toContain("export-code");
    expect(html).toContain("export-part");
    expect(html).not.toContain("export-history");
  });

  it("explains a failure and lists earlier copies without a link", () => {
    const html = view([one({ id: "e3", status: "FAILED", error_code: "too_large", parts: [] }), one({ id: "e4", status: "EXPIRED", parts: [] })]);
    expect(html).toContain("larger than a copy may be");
    expect(html).toContain("export-history");
    expect(html).toContain("Expired");
    expect(html).not.toContain("/parts/");
  });

  it("asks for the password only from who has one, and always for a code", () => {
    expect(view([])).toContain('type="password"');
    const sso = view([], {}, false);
    expect(sso).not.toContain('type="password"');
    expect(sso).toContain('autoComplete="one-time-code"');
  });

  it("says when the access ends", () => {
    expect(view([], { access_ends_on: "2027-03-01" })).toContain("ends on March 1, 2027");
    expect(view([])).not.toContain("access-ends");
  });
});

const ending = (over: Partial<Ending> = {}): Ending => ({
  organization_id: "o1",
  organization_name: "Acme",
  is_active: true,
  plan: null,
  export: { ready_at: null, downloaded: false, in_progress: false },
  open_audits: 2,
  valid_authorizations: 1,
  active_agents: 0,
  live_tasks: 0,
  active_links: 1,
  ...over,
});

describe("ending a relationship", () => {
  it("marks each step from what is there", () => {
    const done = (e: Ending) => ENDING_STEPS.filter((s) => endingSteps(e)[s]);
    expect(done(ending())).toEqual(["agents", "tests"]);
    // Ready is not enough: the client must have taken it.
    expect(endingSteps(ending({ export: { ready_at: at, downloaded: false, in_progress: false } })).export).toBe(false);
    const all = ending({
      is_active: false,
      export: { ready_at: at, downloaded: true, in_progress: false },
      open_audits: 0,
      valid_authorizations: 0,
      active_links: 0,
    });
    expect(done(all)).toEqual([...ENDING_STEPS]);
  });

  it("shows the checklist and the date in both languages", () => {
    const plan = { planned_on: "2027-03-01", created_at: at, created_by: ana };
    const html = render(<EndingView initial={ending({ plan })} />);
    expect(html).toContain("March 1, 2027, announced by &lt;b&gt;Ana&lt;/b&gt;.");
    expect(html).toContain("2 open audits.");
    expect(html).toContain("Withdraw the date");
    const text = render(<EndingView initial={ending()} />, "ro");
    expect(text).toContain("2 audituri deschise.");
    expect(text).toContain("Anunță data");
    expect(text).not.toContain("Retrage data");
    expect(render(<EndingView initial={ending({ is_active: false })} />)).not.toContain('type="date"');
  });

  it("does not deactivate at the first click", () => {
    const html = render(<OrgActiveToggle orgId="o1" name="Acme" active />);
    expect(html).toContain("Deactivate");
    expect(html).not.toContain(en.Admin.confirmDeactivate);
  });
});
