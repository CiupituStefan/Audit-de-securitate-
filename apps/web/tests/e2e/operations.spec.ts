import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, E2E_PASSWORD, OPS_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 07 — audit operations through the UI, against the real stack (synthetic data).
 *
 * Covered here: team assignment, suspension and reinstatement with history; tasks;
 * calendar with explicit time zone and overlap refusal; a document request answered
 * by the client (antivirus-scanned upload + text) and accepted by the lead; an
 * engagement conversation with acknowledgement; role dashboards; tenant isolation.
 * Finding → remediation → retest (lifecycle VERIFIED) is exercised in vuln.spec.ts and
 * report four-eyes approval in reports.spec.ts; both run in the same E2E job.
 */

const RUN = `o${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Lia Lead" };
const AUD = { email: `aud.${RUN}@firm-e2e.example.com`, name: "Tudor Tehnic" };
const REV = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Rita Revizor" };
const CADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Corina Client" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Octav Extern" };
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");

function isoDate(offsetDays = 0): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);
}

async function call<T = Record<string, unknown>>(page: Page, method: string, path: string, data?: unknown): Promise<T> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, { method, headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, ...(data !== undefined ? { data } : {}) });
  expect(res.ok(), `${method} ${path}: ${await res.text()}`).toBeTruthy();
  return (res.status() === 204 ? {} : await res.json()) as T;
}

async function status(page: Page, method: string, path: string, data?: unknown): Promise<number> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, { method, headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, ...(data !== undefined ? { data } : {}) });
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

test.describe.serial("Sprint 07 — audit operations", () => {
  let lead: Page;
  let aud: Page;
  let client: Page;
  let outsider: Page;
  let auditId = "";
  let audUserId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    const admin = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    let session = await (await admin.post("auth/login", { data: { email: OPS_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status).toBe("mfa_enrollment_required");
      const start = await (await admin.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } })).json();
      await admin.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(start.secret) } });
      session = await (await admin.get("auth/session")).json();
    }
    csrf = (await admin.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await admin.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", { name: `E2E Firma Ops ${RUN}`, slug: `e2e-ofirm-${RUN}`, kind: "provider" });
    const other = await post("organizations", { name: `E2E Alt Client O ${RUN}`, slug: `e2e-oother-${RUN}`, kind: "client" });
    const clientOrg = await post("organizations", { name: `E2E Ops SA ${RUN}`, slug: `e2e-oclient-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [provider, AUD, "auditor"],
      [provider, REV, "auditor"],
      [clientOrg, CADMIN, "client_admin"],
      [other, OUTSIDER, "client_user"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await admin.dispose();

    lead = await signInAndEnroll(browser, LEAD.email);
    aud = await signInAndEnroll(browser, AUD.email);
    client = await signInAndEnroll(browser, CADMIN.email);
    outsider = await signIn(browser, OUTSIDER.email);
    const leadUser = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user;
    audUserId = (await call<{ user: { id: string } }>(aud, "GET", "auth/session")).user.id;
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientOrg.id,
      title: `Audit operațiuni ${RUN}`,
      lead_auditor_id: leadUser.id,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    auditId = audit.id;
  });

  test.afterAll(async () => {
    for (const p of [lead, aud, client, outsider]) await p?.context().close();
  });

  test("lead assigns the team; suspension and reinstatement are kept in the history", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/team`);
    for (const [u, role] of [
      [AUD, "technical_specialist"],
      [REV, "reviewer"],
    ] as const) {
      await lead.locator("#team-user").selectOption({ label: `${u.name} (${u.email})` });
      await lead.locator("#team-role").selectOption(role);
      await lead.getByRole("button", { name: "Adaugă în echipă" }).click();
      await expect(lead.getByTestId(`team-member-${u.email}`)).toBeVisible();
    }
    const row = lead.getByTestId(`team-details-${AUD.email}`);
    await row.getByTestId("team-suspend").click();
    await row.getByLabel("Motiv (păstrat în istoric)").fill("Concediu planificat");
    await row.getByTestId("team-status-confirm").click();
    await expect(row.getByTestId("team-status")).toHaveText("Suspendat");
    // Suspended: the team-scoped auditor loses the engagement's team rights at once.
    expect(await status(aud, "POST", `audits/${auditId}/tasks`, { title: "Not allowed while suspended" })).toBeGreaterThanOrEqual(403);
    await row.getByTestId("team-reinstate").click();
    await row.getByLabel("Motiv (păstrat în istoric)").fill("Revenit din concediu");
    await row.getByTestId("team-status-confirm").click();
    await expect(row.getByTestId("team-status")).toHaveText("Activ");
    await expect(lead.getByTestId("team-history")).toContainText("Stare schimbată");
    await expect(lead.getByTestId("team-history")).toContainText("Concediu planificat");
  });

  test("the client sees the team read-only and cannot change it", async () => {
    await client.goto(`/ro/app/audits/${auditId}/team`);
    await expect(client.getByText("clienții nu o pot modifica")).toBeVisible();
    await expect(client.getByTestId("team-suspend")).toHaveCount(0);
    const members = await call<{ id: string; user: { id: string } }[]>(client, "GET", `audits/${auditId}/team`);
    const target = members.find((m) => m.user.id === audUserId)!;
    expect(await status(client, "POST", `audits/${auditId}/team/${target.id}/status`, { status: "withdrawn", reason: "Client attempt" })).toBeGreaterThanOrEqual(403);
  });

  test("lead creates a task; the assignee moves it; history is kept", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=tasks`);
    await lead.getByTestId("task-new").click();
    await lead.locator("#task-title").fill("Colectează regulile firewall");
    await lead.locator("#task-assignee").selectOption({ label: AUD.name });
    await lead.locator("#task-priority").selectOption("high");
    await lead.locator("#task-due").fill(isoDate(5));
    await lead.getByTestId("task-create").click();
    const row = lead.getByTestId("task-Colectează regulile firewall");
    await expect(row.getByTestId("task-status")).toHaveText("De făcut");

    await aud.goto(`/ro/app/audits/${auditId}/operations?tab=tasks`);
    const mine = aud.getByTestId("task-Colectează regulile firewall");
    await mine.getByLabel("Mută în").selectOption("IN_PROGRESS");
    await mine.getByTestId("task-move").click();
    await expect(mine.getByTestId("task-status")).toHaveText("În lucru");
    await mine.getByRole("button", { name: "Istoric" }).click();
    await expect(mine.getByTestId("history-list")).toContainText("IN_PROGRESS");
    // The task is internal: the client does not see it.
    await client.goto(`/ro/app/audits/${auditId}/operations?tab=tasks`);
    await expect(client.getByTestId("tasks-empty")).toBeVisible();
  });

  test("calendar: explicit time zone and overlapping meetings refused", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=calendar`);
    const day = isoDate(3);
    const schedule = async (title: string, start: string, end: string) => {
      await lead.getByTestId("event-new").click();
      await lead.locator("#ev-kind").selectOption("technical_meeting");
      await lead.locator("#ev-title").fill(title);
      await lead.locator("#ev-start").fill(`${day}T${start}`);
      await lead.locator("#ev-end").fill(`${day}T${end}`);
      await lead.locator("#ev-tz").fill("Europe/Bucharest");
      await lead.locator("#ev-visibility").selectOption("engagement");
      await lead.getByLabel(AUD.name).check();
      await lead.getByTestId("event-create").click();
    };
    await schedule("Interviu tehnic rețea", "10:00", "11:00");
    await expect(lead.getByTestId("event-Interviu tehnic rețea")).toContainText("(Europe/Bucharest)");
    await schedule("Sesiune suprapusă", "10:30", "11:30");
    await expect(lead.getByText(/se suprapune cu altă ședință/)).toBeVisible();
    // Engagement-visible meeting: the client sees it in the general calendar.
    await client.goto(`/ro/app/calendar?from=${isoDate()}&to=${isoDate(10)}`);
    await expect(client.getByTestId("event-Interviu tehnic rețea")).toBeVisible();
  });

  test("document request: client uploads and answers; the lead reviews and accepts", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=requests`);
    await lead.getByTestId("request-new").click();
    await lead.locator("#rq-kind").selectOption("document");
    await lead.locator("#rq-title").fill("Diagrama de rețea");
    await lead.locator("#rq-due").fill(isoDate(7));
    await lead.getByTestId("request-create").click();
    await expect(lead.getByTestId("request-Diagrama de rețea").getByTestId("request-status")).toHaveText("Deschisă");

    await client.goto(`/ro/app/audits/${auditId}/operations?tab=requests`);
    await client.waitForLoadState("networkidle");
    const req = client.getByTestId("request-Diagrama de rețea");
    await req.getByLabel("Încarcă fișierul").setInputFiles({ name: "diagrama.pdf", mimeType: "application/pdf", buffer: PDF });
    await req.getByTestId("request-upload").click();
    await expect(req.getByTestId("request-files")).toContainText("diagrama.pdf");
    await expect(req.getByTestId("file-scan")).toHaveText("Curat");
    await req.getByLabel("Răspunsul dumneavoastră").fill('Diagrama atașată. <script>alert("x")</script>');
    await req.getByTestId("request-respond").click();
    await expect(req.getByTestId("request-status")).toHaveText("Clientul a răspuns");
    // Stored and shown as text, never as markup.
    await expect(req.getByTestId("request-response")).toContainText('<script>alert("x")</script>');

    await lead.reload();
    const lreq = lead.getByTestId("request-Diagrama de rețea");
    await lreq.getByTestId("request-review").click();
    await expect(lreq.getByTestId("request-status")).toHaveText("În analiză");
    await lreq.getByTestId("request-accept").click();
    await expect(lreq.getByTestId("request-status")).toHaveText("Acceptată");
  });

  test("conversation between client and team with acknowledgement", async () => {
    await client.goto(`/ro/app/audits/${auditId}/operations?tab=messages`);
    await client.getByTestId("conversation-new").click();
    await client.locator("#cv-title").fill("Întrebări despre fereastra de testare");
    await client.getByTestId("conversation-create").click();
    const conv = client.getByTestId("conversation-Întrebări despre fereastra de testare");
    await expect(conv.getByTestId("message-list").or(conv.getByText("Încă nu există mesaje."))).toBeVisible();
    await conv.getByLabel("Mesaj").fill("Putem testa doar după ora 18:00.");
    await conv.getByLabel("Cere confirmarea de primire").check();
    await conv.getByTestId("message-send").click();
    await expect(conv.getByTestId("message-body")).toHaveText("Putem testa doar după ora 18:00.");

    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=messages`);
    const lconv = lead.getByTestId("conversation-Întrebări despre fereastra de testare");
    await lconv.getByTestId("conversation-open").click();
    await expect(lconv.getByTestId("message-body")).toHaveText("Putem testa doar după ora 18:00.");
    await lconv.getByTestId("message-ack").click();
    await expect(lconv.getByText("Confirmat")).toBeVisible();
  });

  test("role dashboards are scoped server-side", async () => {
    await lead.goto("/ro/app/operations");
    await expect(lead.getByTestId("dashboard-lead")).toBeVisible();
    await expect(lead.getByTestId("dashboard-platform")).toHaveCount(0);
    await expect(lead.getByTestId("dashboard-client")).toHaveCount(0);
    await client.goto("/ro/app/operations");
    await expect(client.getByTestId("dashboard-client")).toBeVisible();
    await expect(client.getByTestId("dashboard-lead")).toHaveCount(0);
    await client.goto("/en/app/operations");
    await expect(client.getByRole("heading", { level: 1, name: "Operations dashboard" })).toBeVisible();
  });

  test("another organisation gets 404 for the audit's operations", async () => {
    await outsider.goto(`/ro/app/audits/${auditId}/operations?tab=requests`);
    await expect(outsider.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    for (const path of ["tasks", "requests", "calendar", "conversations"]) {
      expect(await status(outsider, "GET", `audits/${auditId}/${path}`)).toBe(404);
    }
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(lead, { only: /operations|calendar|team/, atLeast: 3 });
    await crawlAccessible(client, { only: /operations|calendar/, atLeast: 2 });
  });
});
