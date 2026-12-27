import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, E2E_PASSWORD, FLOW_ADMIN_EMAIL, WEB_URL } from "./constants";
import { totp } from "./totp";

/**
 * Sprint 07.1: one continuous engagement through the UI, against the real stack
 * (synthetic data). The steps follow one another in a single audit:
 *
 * 1. the audit is created;
 * 2. the team is assigned;
 * 3. a task is created;
 * 4. a document is requested from a named client contact, and the client answers;
 * 5. a finding is confirmed;
 * 6. remediation is requested and the client declares the fix;
 * 7. the auditor retests with evidence (lifecycle VERIFIED);
 * 8. the report is approved by an independent reviewer.
 *
 * The CVE data come from the offline import of the webServer command (no feed is
 * contacted, no scan is executed). Only preconditions that are not under test go
 * through the API: scope approval, authorization and status transitions.
 */

const RUN = `f${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Florin Flux" };
const REV = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Raluca Revizor" };
const CADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Carmen Client" };
const CLIENT_NAME = `E2E Flux SA ${RUN}`;
const TITLE = `Audit complet ${RUN}`;
const CVE = "CVE-2021-41773";
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");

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
  await expect(page).toHaveURL(/\/ro\/app\//);
  return page;
}

test.describe.serial("Sprint 07.1 — one continuous engagement", () => {
  let lead: Page;
  let reviewer: Page;
  let client: Page;
  let providerId = "";
  let clientOrgId = "";
  let auditId = "";
  let assetId = "";
  let matchUrl = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    const admin = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    let session = await (await admin.post("auth/login", { data: { email: FLOW_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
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
    const provider = await post("organizations", { name: `E2E Firma Flux ${RUN}`, slug: `e2e-ffirm-${RUN}`, kind: "provider" });
    const clientOrg = await post("organizations", { name: CLIENT_NAME, slug: `e2e-fclient-${RUN}`, kind: "client" });
    providerId = provider.id;
    clientOrgId = clientOrg.id;
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [provider, REV, "auditor"],
      [clientOrg, CADMIN, "client_admin"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await admin.dispose();
    lead = await signInAndEnroll(browser, LEAD.email);
    reviewer = await signInAndEnroll(browser, REV.email);
    client = await signInAndEnroll(browser, CADMIN.email);
  });

  test.afterAll(async () => {
    for (const p of [lead, reviewer, client]) await p?.context().close();
  });

  test("1. the lead auditor creates the audit; scope and authorization are approved", async () => {
    await lead.goto("/ro/app/audits/new");
    await lead.getByLabel("Organizație auditată").selectOption({ label: CLIENT_NAME });
    await lead.getByLabel("Titlul auditului").fill(TITLE);
    await lead.getByLabel("Auditor responsabil").selectOption({ label: `${LEAD.name} (${LEAD.email})` });
    await lead.getByLabel("Data de început").fill(isoDate());
    await lead.getByLabel("Data de sfârșit").fill(isoDate(30));
    await lead.getByRole("button", { name: "Creează auditul" }).click();
    await expect(lead).toHaveURL(/\/ro\/app\/audits\/[0-9a-f-]{36}$/);
    auditId = new URL(lead.url()).pathname.split("/").pop()!;
    await expect(lead.getByRole("heading", { level: 1, name: TITLE })).toBeVisible();

    // Preconditions, not under test here (covered by workflow.spec.ts).
    const leadUser = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user;
    const scope = await call<{ id: string }>(lead, "POST", `audits/${auditId}/scope/versions`, {
      objectives: "Evaluarea serverului web public.",
      systems: ["Server web"],
      networks: [],
      domains: [],
      exclusions: [],
      frameworks: ["iso_27001"],
      methodology: "OWASP WSTG",
    });
    await call(lead, "POST", `audits/${auditId}/scope/versions/${scope.id}/submit`);
    await call(client, "POST", `audits/${auditId}/scope/versions/${scope.id}/approve`, {});
    assetId = (
      await call<{ id: string }>(client, "POST", `organizations/${clientOrgId}/assets`, {
        name: `web-flux-${RUN}`,
        asset_type: "server",
        ip_address: "10.40.0.5",
        environment: "production",
        criticality: "high",
      })
    ).id;
    await call(client, "POST", `organizations/${clientOrgId}/assets/${assetId}/software`, {
      vendor: "Apache",
      product: "HTTP Server",
      version: "2.4.49",
      cpe: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
      source: "client_declared",
    });
    const authz = await call<{ id: string }>(lead, "POST", `audits/${auditId}/authorizations`, {
      client_signatory_name: CADMIN.name,
      provider_responsible_user_id: leadUser.id,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [assetId],
    });
    await call(lead, "POST", `audits/${auditId}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(client, "POST", `audits/${auditId}/authorizations/${authz.id}/approve`);
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) {
      await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    }
    expect(providerId).not.toBe("");
  });

  test("2. the team is assigned with an independent reviewer", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/team`);
    await lead.locator("#team-user").selectOption({ label: `${REV.name} (${REV.email})` });
    await lead.locator("#team-role").selectOption("reviewer");
    await lead.getByRole("button", { name: "Adaugă în echipă" }).click();
    await expect(lead.getByTestId(`team-member-${REV.email}`)).toBeVisible();
    await expect(lead.getByTestId("team-history")).toContainText(REV.name);
  });

  test("3. a task, and an engagement meeting with the client invited", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=tasks`);
    await lead.getByTestId("task-new").click();
    await lead.locator("#task-title").fill("Verifică versiunea serverului web");
    await lead.locator("#task-assignee").selectOption({ label: LEAD.name });
    await lead.locator("#task-due").fill(isoDate(5));
    await lead.getByTestId("task-create").click();
    await expect(lead.getByTestId("task-Verifică versiunea serverului web").getByTestId("task-status")).toHaveText("De făcut");

    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=calendar`);
    await lead.getByTestId("event-new").click();
    await lead.locator("#ev-kind").selectOption("opening_meeting");
    await lead.locator("#ev-title").fill("Ședință de deschidere flux");
    await lead.locator("#ev-start").fill(`${isoDate(2)}T09:00`);
    await lead.locator("#ev-end").fill(`${isoDate(2)}T10:00`);
    await lead.locator("#ev-tz").fill("Europe/Bucharest");
    await lead.locator("#ev-visibility").selectOption("engagement");
    // Client contacts are offered only for meetings the client can see.
    await lead.getByLabel(CADMIN.name).check();
    await lead.getByTestId("event-create").click();
    await expect(lead.getByTestId("event-Ședință de deschidere flux")).toContainText("(Europe/Bucharest)");
    await client.goto(`/ro/app/calendar?from=${isoDate()}&to=${isoDate(10)}`);
    await expect(client.getByTestId("event-Ședință de deschidere flux")).toBeVisible();
  });

  test("4. a document is requested from a named client contact; the client answers; the lead accepts", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/operations?tab=requests`);
    await lead.getByTestId("request-new").click();
    await lead.locator("#rq-kind").selectOption("document");
    await lead.locator("#rq-title").fill("Configurația serverului web");
    await lead.locator("#rq-due").fill(isoDate(7));
    await lead.locator("#rq-assignee").selectOption({ label: CADMIN.name });
    await lead.getByTestId("request-create").click();
    await expect(lead.getByTestId("request-Configurația serverului web").getByTestId("request-status")).toHaveText("Deschisă");

    await client.goto(`/ro/app/audits/${auditId}/operations?tab=requests`);
    await client.waitForLoadState("networkidle");
    const req = client.getByTestId("request-Configurația serverului web");
    await req.getByLabel("Încarcă fișierul").setInputFiles({ name: "httpd-conf.pdf", mimeType: "application/pdf", buffer: PDF });
    await req.getByTestId("request-upload").click();
    await expect(req.getByTestId("file-scan")).toHaveText("Curat");
    await req.getByLabel("Răspunsul dumneavoastră").fill("Configurația actuală, versiunea 2.4.49.");
    await req.getByTestId("request-respond").click();
    await expect(req.getByTestId("request-status")).toHaveText("Clientul a răspuns");

    await lead.reload();
    const lreq = lead.getByTestId("request-Configurația serverului web");
    await lreq.getByTestId("request-review").click();
    await expect(lreq.getByTestId("request-status")).toHaveText("În analiză");
    await lreq.getByTestId("request-accept").click();
    await expect(lreq.getByTestId("request-status")).toHaveText("Acceptată");
  });

  test("5. the finding is confirmed by the auditor; only then does the client see it", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/vulnerabilities`);
    await lead.getByTestId("correlate").getByRole("button", { name: "Rulează corelarea" }).click();
    const match = lead.getByTestId(`match-${CVE}`);
    await expect(match).toBeVisible();
    await client.goto(`/ro/app/audits/${auditId}/vulnerabilities`);
    await expect(client.getByTestId("matches-empty")).toBeVisible();
    await match.getByRole("link", { name: CVE }).click();
    await expect(lead).toHaveURL(/\/vulnerabilities\/[0-9a-f-]{36}$/);
    matchUrl = new URL(lead.url()).pathname.replace(/^\/ro/, "");
    const decision = lead.getByTestId("decision-form");
    await decision.getByLabel("Decizie").selectOption("CONFIRMED");
    await decision.getByLabel("Justificare *").fill("Versiunea 2.4.49 confirmată din documentul primit de la client.");
    await decision.getByRole("button", { name: "Salvează decizia" }).click();
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Confirmată");
    await lead.getByTestId("risk-preview").getByRole("button", { name: "Salvează evaluarea" }).click();
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Risc evaluat");
    await client.goto(`/ro${matchUrl}`);
    await expect(client.getByTestId("match-cve")).toHaveText(CVE);
  });

  test("6. remediation is requested; the client plans it and declares the fix (IMPLEMENTED, not VERIFIED)", async () => {
    await lead.goto(`/ro${matchUrl}`);
    const rem = lead.getByTestId("remediation-form");
    await rem.getByLabel("Recomandare *").fill("Actualizați Apache HTTP Server la 2.4.51 sau mai nou.");
    await rem.getByRole("button", { name: "Solicită remedierea" }).click();
    await expect(lead.getByTestId("lifecycle-status")).toHaveText("Deschisă");

    // A question about the finding, on the subject chosen from the list.
    await client.goto(`/ro/app/audits/${auditId}/operations?tab=messages`);
    await client.waitForLoadState("networkidle");
    await client.getByTestId("conversation-new").click();
    await client.getByTestId("conversation-subject").selectOption("vulnerability");
    await expect(client.getByTestId("conversation-subject-id").locator("option")).toContainText([CVE]);
    await client.locator("#cv-title").fill("Fereastra de actualizare");
    await client.getByTestId("conversation-create").click();
    await expect(client.getByText("Fereastra de actualizare").first()).toBeVisible();

    await client.goto(`/ro${matchUrl}`);
    const progress = client.getByTestId("progress-form");
    await progress.getByLabel("Actualizare").selectOption("DECLARED_FIXED");
    await progress.getByLabel("Notă *").fill("Actualizat la 2.4.58.");
    await progress.getByRole("button", { name: "Salvează actualizarea" }).click();
    await expect(client.getByTestId("lifecycle-status")).toHaveText("Implementată");
    await expect(client.getByTestId("remediation-request-retest")).toHaveCount(0);
  });

  test("7. the auditor retests with evidence: VERIFIED", async () => {
    await lead.goto(`/ro${matchUrl}`);
    const upload = lead.getByTestId("document-form");
    await upload.getByLabel("Fișier *").setInputFiles({ name: "retestare.pdf", mimeType: "application/pdf", buffer: PDF });
    await upload.getByRole("button", { name: "Încarcă documentul" }).click();
    await expect(lead.getByTestId("documents")).toContainText("retestare.pdf");
    await lead.reload();
    const retest = lead.getByTestId("retest-form");
    await retest.getByLabel("Rezultat").selectOption("FIXED");
    await retest.getByLabel("Metodă").selectOption("document_review");
    await retest.getByLabel("Document doveditor").selectOption({ label: "retestare.pdf" });
    await retest.getByLabel("Ce a fost verificat *").fill("Pachetul instalat indică 2.4.58.");
    await retest.getByRole("button", { name: "Salvează retestarea" }).click();
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Retestată");
    await expect(lead.getByTestId("lifecycle-status")).toHaveText("Verificată");
  });

  test("8. the report is approved by the independent reviewer, never by the lead", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/reports`);
    const create = lead.getByTestId("create-report");
    await create.getByLabel("Tip de raport").selectOption("technical");
    await create.getByRole("button", { name: "Creează raportul" }).click();
    await lead.getByTestId("report-technical").getByRole("link", { name: "Raport tehnic" }).click();
    await lead.getByTestId("generate-version").getByRole("button", { name: "Generează versiunea" }).click();
    await lead.getByTestId("version-1").getByRole("link", { name: /v1/ }).click();
    await expect(lead).toHaveURL(/\/versions\/[0-9a-f-]{36}$/);
    const versionUrl = lead.url().replace(/^https?:\/\/[^/]+\/ro/, "");
    await lead.getByTestId("action-submit").getByRole("button").click();
    await expect(lead.getByTestId("version-status")).toHaveText("Revizia auditorului");
    await lead.getByTestId("action-complete_review").getByRole("button").click();
    await expect(lead.getByTestId("version-status")).toHaveText("Aprobare reviewer");
    await expect(lead.getByTestId("action-approve")).toHaveCount(0);
    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    await reviewer.goto(`/ro${versionUrl}`);
    await reviewer.getByTestId("action-approve").getByRole("button").click();
    await expect(reviewer.getByTestId("version-status")).toHaveText("Aprobată", { timeout: 30_000 });
    await expect(reviewer.getByTestId("pdf-sha")).toHaveText(/^[0-9a-f]{64}$/);
    // The approved snapshot carries the verified finding.
    await expect(reviewer.getByText(/vulnerabilități confirmate 1, neconfirmate 0/)).toBeVisible();
  });

  // Every page each role can reach; one test per role, because each takes minutes.
  for (const [role, person, atLeast] of [
    ["lead auditor", () => lead, 50],
    ["reviewer", () => reviewer, 45],
    ["client", () => client, 30],
  ] as const) {
    test(`the pages of the ${role} are accessible, in both languages`, async () => {
      test.setTimeout(300_000);
      await crawlAccessible(person(), { atLeast });
    });
  }
});
