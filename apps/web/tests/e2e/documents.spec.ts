import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, DOC_ADMIN_EMAIL, E2E_PASSWORD, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 10 — client document library through the UI, against the real stack
 * (synthetic data).
 *
 * A client user creates a document (hostile title), uploads a version that is scanned,
 * activates it and shares it with the audit. The lead sees exactly that version, reviews
 * it and links it to a compliance control: no compliance status appears. A restricted
 * document shared by one client administrator waits until a second administrator
 * approves it; on the provider side the team auditor cannot download it and the
 * reviewer can. A request is answered with "choose from library". Other tenants get 404.
 */

const RUN = `d${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Dan Lead" };
const REVIEWER = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Rodica Reviewer" };
const AUDITOR = { email: `aud.${RUN}@firm-e2e.example.com`, name: "Andrei Auditor" };
const ADMIN = { email: `adm.${RUN}@client-e2e.example.com`, name: "Ana Admin" };
const ADMIN2 = { email: `adm2.${RUN}@client-e2e.example.com`, name: "Bogdan Admin" };
const USER = { email: `user.${RUN}@client-e2e.example.com`, name: "Ula User" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Otto Extern" };
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const XSS = `<img src=x onerror="window.__xss=1"> Politica ${RUN}`;

function isoDate(offsetDays = 0): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);
}

async function call<T = Record<string, unknown>>(page: Page, method: string, path: string, data?: unknown, multipart?: Record<string, unknown>): Promise<T> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, {
    method,
    headers: { "X-CSRF-Token": csrf, Origin: WEB_URL },
    ...(data !== undefined ? { data } : {}),
    ...(multipart ? { multipart: multipart as never } : {}),
  });
  expect(res.ok(), `${method} ${path}: ${await res.text()}`).toBeTruthy();
  return (res.status() === 204 ? {} : await res.json()) as T;
}

async function status(page: Page, method: string, path: string, data?: unknown): Promise<number> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, {
    method,
    headers: { "X-CSRF-Token": csrf, Origin: WEB_URL },
    ...(data !== undefined ? { data } : {}),
  });
  return res.status();
}

async function signInAndEnroll(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
  await expect(page).toHaveURL(/\/ro\/mfa$/);
  await page.getByRole("button", { name: "Generează cheia de configurare" }).click();
  const secret = (await page.getByTestId("mfa-secret").textContent())!.trim();
  await page.getByLabel("Cod de verificare").fill(totp(secret));
  await page.getByRole("button", { name: "Confirmă și activează" }).click();
  await page.getByLabel("Am salvat codurile de recuperare").check();
  await page.getByRole("button", { name: "Continuă către platformă" }).click();
  await expect(page).toHaveURL(/\/ro\/app\/(auditor|client|settings)$/);
  page.on("dialog", (d) => void d.accept());
  return page;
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

test.describe.serial("Sprint 10 — document library", () => {
  let lead: Page;
  let reviewer: Page;
  let auditor: Page;
  let admin: Page;
  let admin2: Page;
  let user: Page;
  let outsider: Page;
  let auditId = "";
  let clientOrgId = "";
  let docId = "";
  let restrictedShareId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    let session = await (await api.post("auth/login", { data: { email: DOC_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status).toBe("mfa_enrollment_required");
      const start = await (await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } })).json();
      await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(start.secret) } });
      session = await (await api.get("auth/session")).json();
    }
    csrf = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", { name: `E2E Firma D ${RUN}`, slug: `e2e-dfirm-${RUN}`, kind: "provider" });
    const other = await post("organizations", { name: `E2E Alt Client D ${RUN}`, slug: `e2e-dother-${RUN}`, kind: "client" });
    const clientOrg = await post("organizations", { name: `E2E Documente SA ${RUN}`, slug: `e2e-dclient-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [provider, REVIEWER, "auditor"],
      [provider, AUDITOR, "auditor"],
      [clientOrg, ADMIN, "client_admin"],
      [clientOrg, ADMIN2, "client_admin"],
      [clientOrg, USER, "client_user"],
      [other, OUTSIDER, "client_admin"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await api.dispose();
    clientOrgId = clientOrg.id;

    lead = await signInAndEnroll(browser, LEAD.email);
    reviewer = await signInAndEnroll(browser, REVIEWER.email);
    auditor = await signInAndEnroll(browser, AUDITOR.email);
    admin = await signInAndEnroll(browser, ADMIN.email);
    admin2 = await signInAndEnroll(browser, ADMIN2.email);
    user = await signIn(browser, USER.email);
    outsider = await signInAndEnroll(browser, OUTSIDER.email);
    const me = async (p: Page) => (await call<{ user: { id: string } }>(p, "GET", "auth/session")).user.id;
    const leadId = await me(lead);
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientOrg.id,
      title: `Audit documente ${RUN}`,
      lead_auditor_id: leadId,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    auditId = audit.id;
    await call(lead, "POST", `audits/${auditId}/team`, { user_id: await me(reviewer), role: "reviewer" });
    await call(lead, "POST", `audits/${auditId}/team`, { user_id: await me(auditor), role: "auditor" });
  });

  test.afterAll(async () => {
    for (const p of [lead, reviewer, auditor, admin, admin2, user, outsider]) await p?.context().close();
  });

  test("a client user creates, uploads, activates and shares a document", async () => {
    await user.goto("/ro/app/documents");
    await expect(user.getByRole("heading", { name: "Documente", level: 1 })).toBeVisible();
    await expect(user.getByTestId("library-empty")).toBeVisible();
    await user.getByTestId("library-new").click();
    await user.getByTestId("doc-title").fill(XSS);
    await user.getByTestId("doc-create").click();
    await expect(user).toHaveURL(/\/ro\/app\/documents\/[0-9a-f-]{36}$/);
    docId = user.url().split("/").pop()!;
    await expect(user.getByTestId("doc-heading")).toContainText("DOC-001");
    await expect(user.getByTestId("doc-status")).toHaveText("Ciornă");
    await user.getByTestId("doc-file").setInputFiles({ name: "politica.pdf", mimeType: "application/pdf", buffer: PDF });
    await user.getByTestId("doc-upload").click();
    await expect(user.getByTestId("doc-versions")).toContainText("Curat");
    await expect(user.getByTestId("doc-versions")).toContainText("SHA-256");
    await user.getByTestId("doc-to-ACTIVE").click();
    await expect(user.getByTestId("doc-status")).toHaveText("Activ");
    await user.getByTestId("share-submit").click();
    await expect(user.getByTestId("doc-shares")).toContainText("Partajat");
    expect(await user.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  });

  test("the lead reviews and links the shared version; nothing is decided by it", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/documents`);
    const row = lead.getByTestId("audit-doc-DOC-001");
    await expect(row).toBeVisible();
    await expect(row).toContainText("nerevizuit");
    await expect(row.getByTestId("audit-doc-download")).toBeVisible();
    expect(await lead.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    await row.getByTestId("review-status").selectOption("outdated");
    await row.getByTestId("review-note").fill("Versiunea este din 2019.");
    await row.getByTestId("review-submit").click();
    await expect(row.getByTestId("latest-review")).toHaveText("Depășit");
    await row.getByTestId("link-control").fill("A.5.15");
    await row.getByTestId("link-submit").click();
    await expect(row.getByTestId("audit-doc-links")).toContainText("A.5.15");
    // No compliance assessment was created by the link or the review.
    const assessments = await call<unknown[]>(lead, "GET", `audits/${auditId}/compliance/assessments`);
    expect(assessments).toEqual([]);
    // The client sees the review note, not the team's links.
    await user.goto(`/ro/app/audits/${auditId}/documents`);
    await expect(user.getByTestId("audit-doc-DOC-001")).toContainText("Versiunea este din 2019.");
    await expect(user.getByTestId("audit-doc-links")).toHaveCount(0);
  });

  test("a restricted share needs a second administrator; downloads are limited", async () => {
    const doc = await call<{ id: string }>(admin, "POST", `organizations/${clientOrgId}/library/documents`, {
      title: `Reguli firewall ${RUN}`,
      doc_type: "record",
      classification: "restricted",
    });
    await call(admin, "POST", `library/documents/${doc.id}/versions`, undefined, {
      file: { name: "firewall.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await admin.goto(`/ro/app/documents/${doc.id}`);
    await admin.getByTestId("doc-to-ACTIVE").click();
    await expect(admin.getByTestId("doc-status")).toHaveText("Activ");
    await admin.getByTestId("share-submit").click();
    await expect(admin.getByTestId("doc-shares")).toContainText("Așteaptă aprobarea");
    await expect(admin.getByTestId("share-approve")).toHaveCount(0);
    // The provider sees nothing before approval; the client user does not see the document.
    await lead.goto(`/ro/app/audits/${auditId}/documents`);
    await expect(lead.getByTestId("audit-doc-DOC-002")).toHaveCount(0);
    expect(await status(user, "GET", `library/documents/${doc.id}`)).toBe(404);
    await admin2.goto("/ro/app/documents");
    await expect(admin2.getByTestId("pending-approvals")).toContainText("DOC-002");
    await admin2.goto(`/ro/app/documents/${doc.id}`);
    await admin2.getByTestId("share-approve").click();
    await expect(admin2.getByTestId("doc-shares")).toContainText("Partajat");
    const shares = await call<{ id: string; reference: string }[]>(lead, "GET", `audits/${auditId}/documents`);
    restrictedShareId = shares.find((s) => s.reference === "DOC-002")!.id;
    await auditor.goto(`/ro/app/audits/${auditId}/documents`);
    const row = auditor.getByTestId("audit-doc-DOC-002");
    await expect(row).toContainText("Restricționat");
    await expect(row.getByTestId("audit-doc-download")).toHaveCount(0);
    expect(await status(auditor, "GET", `audits/${auditId}/documents/${restrictedShareId}/download`)).toBe(403);
    expect(await status(reviewer, "GET", `audits/${auditId}/documents/${restrictedShareId}/download`)).toBe(200);
  });

  test("a request is answered from the library; other tenants get 404", async () => {
    await call(lead, "POST", `audits/${auditId}/requests`, {
      kind: "document",
      title: `Politica de acces ${RUN}`,
      description: "Versiunea semnată.",
      due_date: isoDate(7),
    });
    await user.goto(`/ro/app/audits/${auditId}/operations?tab=requests`);
    await user.getByTestId("request-library-open").click();
    const select = user.getByTestId("request-library-select");
    const option = select.locator("option", { hasText: "DOC-001" });
    await select.selectOption({ value: (await option.getAttribute("value"))! });
    await user.getByTestId("request-library-submit").click();
    await expect(user.getByTestId(`request-Politica de acces ${RUN}`)).toContainText("politica.pdf");
    // Other tenants: nothing exists for them.
    expect(await status(outsider, "GET", `library/documents/${docId}`)).toBe(404);
    expect(await status(outsider, "GET", `organizations/${clientOrgId}/library/documents`)).toBe(404);
    expect(await status(outsider, "GET", `audits/${auditId}/documents`)).toBe(404);
    // Provider users have no library access.
    expect(await status(lead, "GET", `library/documents/${docId}`)).toBe(404);
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(admin, { only: /\/documents/, atLeast: 2 });
    await crawlAccessible(lead, { only: /\/documents/, atLeast: 1 });
  });
});
