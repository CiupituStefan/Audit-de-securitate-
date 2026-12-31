import { execFileSync } from "node:child_process";
import { expect, test, type Browser, type Page } from "@playwright/test";
import { expectAccessible } from "./a11y";
import { E2E_PASSWORD, FILES_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";

/**
 * Sprint 23 — the regular check of stored files, through the UI, against the real stack
 * (synthetic data). A client's file goes missing from the disk: the nightly check finds it,
 * administrators are told in numbers, the client's log names it, the download says so. Once
 * it is put back, the next check closes the problem.
 */

const RUN = `f${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Lia Lead" };
const CLARA = { email: `clara.${RUN}@client-e2e.example.com`, name: "Clara Client" };
const CLIENT = `E2E Fisiere SRL ${RUN}`;
const FILE = `politica-${RUN}.pdf`;
const DB = process.env.E2E_DATABASE_URL ?? "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit_e2e";
const isoDate = (offsetDays = 0) => new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);

function files(...args: string[]): void {
  execFileSync("uv", ["run", "python", "tests/e2e_stored_files.py", ...args], {
    cwd: "../api",
    env: { ...process.env, PYTHONPATH: ".", CA_ENVIRONMENT: "test", CA_DATABASE_URL: DB },
    stdio: "pipe",
  });
}

async function call<T = { id: string }>(page: Page, method: string, path: string, data?: unknown, multipart?: Record<string, unknown>): Promise<T> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, { method, headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, ...(data !== undefined ? { data } : {}), ...(multipart ? { multipart: multipart as never } : {}) });
  expect(res.ok(), `${method} ${path}: ${await res.text()}`).toBeTruthy();
  return (await res.json()) as T;
}

async function signIn(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
  await completeMfa(page, email);
  return page;
}

test.describe.serial("Sprint 23 — stored files", () => {
  let admin: Page;
  let lead: Page;
  let clara: Page;
  let clientId = "";
  let auditId = "";
  let download = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    admin = await signIn(browser, FILES_ADMIN_EMAIL);
    const providerId = (await call(admin, "POST", "organizations", { name: `E2E Firma F ${RUN}`, slug: `e2e-ffirm-${RUN}`, kind: "provider" })).id;
    clientId = (await call(admin, "POST", "organizations", { name: CLIENT, slug: `e2e-fclient-${RUN}`, kind: "client" })).id;
    await call(admin, "POST", `organizations/${providerId}/members`, { email: LEAD.email, full_name: LEAD.name, role: "lead_auditor", initial_password: E2E_PASSWORD });
    await call(admin, "POST", `organizations/${clientId}/members`, { email: CLARA.email, full_name: CLARA.name, role: "client_admin", initial_password: E2E_PASSWORD });
    await call(admin, "POST", `organizations/${providerId}/clients`, { client_organization_id: clientId });
    lead = await signIn(browser, LEAD.email);
    clara = await signIn(browser, CLARA.email);
    const me = async (p: Page) => (await call<{ user: { id: string } }>(p, "GET", "auth/session")).user.id;
    auditId = (await call(lead, "POST", "audits", { provider_organization_id: providerId, client_organization_id: clientId, title: `Audit cu fișiere ${RUN}`, lead_auditor_id: await me(lead), start_date: isoDate(), end_date: isoDate(30) })).id;
    const request = await call(lead, "POST", `audits/${auditId}/requests`, { kind: "document", title: "Politica de parole", due_date: isoDate(10), assignee_user_id: await me(clara) });
    const upload = (name: string) => call(clara, "POST", `audits/${auditId}/requests/${request.id}/files`, undefined, { file: { name, mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.4\n%%EOF\n") }, description: "Politica" });
    // The check calls a file missing only when the store still gives another one.
    await upload(`anexa-${RUN}.pdf`);
    const file = await upload(FILE);
    download = `/api/v1/audits/${auditId}/requests/${request.id}/files/${file.id}/download`;
  });

  test.afterAll(async () => {
    for (const p of [admin, lead, clara]) await p?.context().close();
  });

  test("administrators see numbers and keys, never a file or a client", async () => {
    files("check");
    await admin.goto("/ro/app/admin");
    await admin.getByRole("link", { name: "Fișiere stocate" }).click();
    await expect(admin.getByRole("heading", { level: 1, name: "Fișiere stocate" })).toBeVisible();
    await expect(admin.getByTestId("file-keys")).toContainText("cheia curentă");
    await expect(admin.getByTestId("file-numbers")).toContainText("Neverificate încă0");
    await expect(admin.locator("main")).not.toContainText(CLIENT);
    await expectAccessible(admin);
  });

  test("a file that went missing is found, told and refused with a reason", async () => {
    test.setTimeout(90_000);
    files("hide", FILE);
    files("check");
    await admin.goto("/ro/app/notifications");
    const notice = admin.getByRole("listitem").filter({ hasText: "Fișiere stocate care lipsesc" }).first();
    await expect(notice).toBeVisible();
    await expect(notice).not.toContainText(CLIENT);
    await admin.goto("/en/app/admin/stored-files");
    await expect(admin.getByTestId("files-state")).toHaveAttribute("data-state", "problems");
    await expect(admin.getByTestId("file-problems")).toContainText(/Files of requests.*missing/);
    await expect(admin.locator("main")).not.toContainText(FILE);
    await expectAccessible(admin);

    const res = await clara.request.get(download);
    expect(res.status()).toBe(409);
    await clara.goto(`/ro/app/security-log?org=${clientId}`);
    const line = clara.locator("tr[data-action='file.check']").first();
    await expect(line).toContainText("Verificarea periodică a unui fișier stocat");
  });

  test("put back from a copy, the problem closes by itself", async () => {
    test.setTimeout(90_000);
    files("put-back", FILE);
    files("check");
    await admin.goto("/ro/app/admin/stored-files");
    await expect(admin.getByTestId("file-problems").getByText(/Fișiere din cereri/)).toHaveCount(0);
    expect((await clara.request.get(download)).status()).toBe(200);
  });

  test("nobody else opens the page", async () => {
    for (const p of [lead, clara]) {
      expect((await p.goto("/ro/app/admin/stored-files"))?.status()).toBe(404);
      expect((await p.request.get("/api/v1/admin/stored-files")).status()).toBe(403);
    }
  });
});
