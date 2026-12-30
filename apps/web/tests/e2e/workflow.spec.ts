import { expect, request, test, type APIRequestContext, type Browser, type Page } from "@playwright/test";
import { API_URL, E2E_PASSWORD, PLATFORM_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 02 main flow against the real stack. Setup uses only public API endpoints
 * as a platform administrator (organisations, members, provider↔client link);
 * everything after that is driven through the UI by the two parties.
 *
 * Sprint 03 additions: antivirus verdicts on uploads, proof of control of the
 * declared IP range (confirmed by a second client administrator) before the
 * testing gate opens, the audit team with an independent reviewer, in-app
 * notifications and the platform administration console.
 */

const RUN = Date.now().toString(36);
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Ana Auditor" };
const CLIENT_ADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Radu Client" };
const CLIENT_ADMIN2 = { email: `ciso.${RUN}@client-e2e.example.com`, name: "Elena Securitate" };
const REVIEWER = { email: `reviewer.${RUN}@firm-e2e.example.com`, name: "Mihai Reviewer" };
// EICAR test string inside a PDF stream (detected by ClamAV and by the test double).
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const INFECTED_PDF = Buffer.from(`%PDF-1.4\n1 0 obj<< /Length 68 >>stream\n${EICAR}\nendstream endobj\n%%EOF\n`);
let adminTotpSecret = "";
let adminTotpStep = 0;
const PROVIDER_NAME = `E2E Audit Firm ${RUN}`;
const CLIENT_NAME = `E2E Client SA ${RUN}`;
const AUDIT_TITLE = `Audit securitate infrastructură ${RUN}`;
const ASSET_NAME = `srv-app-${RUN}`;

function isoDate(offsetDays = 0): string {
  const d = new Date(Date.now() + offsetDays * 86_400_000);
  return d.toISOString().slice(0, 10);
}

async function apiSession(email: string): Promise<{ api: APIRequestContext; csrf: string; secret: string | null }> {
  const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
  const res = await api.post("auth/login", { data: { email, password: E2E_PASSWORD } });
  expect(res.status(), await res.text()).toBe(200);
  let session = await res.json();
  let csrf: string = session.csrf_token;
  let enrolled: string | null = null;
  if (session.status === "mfa_enrollment_required") {
    const start = await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } });
    expect(start.status(), await start.text()).toBe(200);
    const { secret } = await start.json();
    enrolled = secret;
    const confirm = await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(secret) } });
    expect(confirm.status(), await confirm.text()).toBe(200);
    session = await (await api.get("auth/session")).json();
  }
  expect(session.status).toBe("authenticated");
  // The session (and its CSRF token) rotates on MFA completion: use the current cookie.
  const cookie = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf");
  csrf = cookie?.value ?? csrf;
  return { api, csrf, secret: enrolled };
}

async function post(api: APIRequestContext, csrf: string, path: string, data: unknown) {
  const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
  expect(res.status(), await res.text()).toBe(201);
  return res.json();
}

/** Signs in through the UI and enrolls MFA (privileged roles), like a first-time user. */
async function signInAndEnroll(browser: Browser, email: string): Promise<Page> {
  const context = await browser.newContext();
  const page = await context.newPage();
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
  await expect(page).toHaveURL(/\/ro\/app\/(auditor|client)$/);
  return page;
}

test.describe.serial("audit management workflow", () => {
  let lead: Page;
  let client: Page;
  let auditUrl = "";

  test.beforeAll(async () => {
    const { api, csrf, secret } = await apiSession(PLATFORM_ADMIN_EMAIL);
    adminTotpSecret = secret ?? "";
    adminTotpStep = Math.floor(Date.now() / 30_000);
    const provider = await post(api, csrf, "organizations", { name: PROVIDER_NAME, slug: `e2e-firm-${RUN}`, kind: "provider" });
    const clientOrg = await post(api, csrf, "organizations", { name: CLIENT_NAME, slug: `e2e-client-${RUN}`, kind: "client" });
    await post(api, csrf, `organizations/${provider.id}/members`, {
      email: LEAD.email,
      full_name: LEAD.name,
      role: "lead_auditor",
      initial_password: E2E_PASSWORD,
    });
    await post(api, csrf, `organizations/${clientOrg.id}/members`, {
      email: CLIENT_ADMIN.email,
      full_name: CLIENT_ADMIN.name,
      role: "client_admin",
      initial_password: E2E_PASSWORD,
    });
    await post(api, csrf, `organizations/${clientOrg.id}/members`, {
      email: CLIENT_ADMIN2.email,
      full_name: CLIENT_ADMIN2.name,
      role: "client_admin",
      initial_password: E2E_PASSWORD,
    });
    await post(api, csrf, `organizations/${provider.id}/members`, {
      email: REVIEWER.email,
      full_name: REVIEWER.name,
      role: "auditor",
      initial_password: E2E_PASSWORD,
    });
    await post(api, csrf, `organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await api.dispose();
  });

  test.afterAll(async () => {
    await lead?.context().close();
    await client?.context().close();
  });

  test("lead auditor creates an audit and submits the scope", async ({ browser }) => {
    lead = await signInAndEnroll(browser, LEAD.email);
    await expect(lead.getByText("Nu există încă audituri. Creați primul audit din pagina „Audituri”.")).toBeVisible();

    await lead.getByRole("link", { name: "Audituri", exact: true }).click();
    await expect(lead.getByRole("heading", { level: 1, name: "Auditurile mele" })).toBeVisible();
    await lead.getByRole("link", { name: "Creare audit" }).first().click();
    await expect(lead).toHaveURL(/\/ro\/app\/audits\/new$/);

    // Server-side validation is shown in the form.
    await lead.getByRole("button", { name: "Creează auditul" }).click();
    await expect(lead.locator("#title-error")).toBeVisible();

    await lead.getByLabel("Organizație auditată").selectOption({ label: CLIENT_NAME });
    await lead.getByLabel("Titlul auditului").fill(AUDIT_TITLE);
    await lead.getByLabel("Auditor responsabil").selectOption({ label: `${LEAD.name} (${LEAD.email})` });
    await lead.getByLabel("Data de început").fill(isoDate());
    await lead.getByLabel("Data de sfârșit").fill(isoDate(30));
    await lead.getByRole("button", { name: "Creează auditul" }).click();
    await expect(lead).toHaveURL(/\/ro\/app\/audits\/[0-9a-f-]{36}$/);
    auditUrl = new URL(lead.url()).pathname.replace(/^\/ro/, "");
    await expect(lead.getByRole("heading", { level: 1, name: AUDIT_TITLE })).toBeVisible();
    await expect(lead.getByTestId("audit-status")).toHaveText("Ciornă");
    await expect(lead.getByTestId("audit-reference")).toHaveText(/^AUD-\d{4}-\d{4}$/);
    // Approval is impossible without an approved scope and authorization: not offered.
    await expect(lead.getByRole("button", { name: "Treci la: Aprobat" })).toHaveCount(0);

    await lead.getByRole("link", { name: "Domeniu", exact: true }).click();
    await lead.getByRole("button", { name: "Începe o versiune nouă" }).click();
    await lead.getByLabel("Obiectivele auditului").fill("Evaluarea securității infrastructurii de producție.");
    await lead.getByLabel("Rețele și intervale IP declarate").fill("10.20.0.0/24");
    await lead.getByLabel("Excluderi explicite").fill("10.20.0.200/32");
    await lead.getByLabel("ISO/IEC 27001").check();
    await lead.getByRole("button", { name: "Salvează ciorna" }).click();
    await expect(lead.getByText("Ciorna a fost salvată.")).toBeVisible();
    await lead.getByRole("button", { name: "Trimite spre aprobarea clientului" }).click();
    await expect(lead.getByText("Se așteaptă decizia organizației client.")).toBeVisible();

    await lead.getByRole("link", { name: "Prezentare", exact: true }).click();
    await lead.getByRole("button", { name: "Treci la: În așteptarea aprobării" }).click();
    await expect(lead.getByTestId("audit-status")).toHaveText("În așteptarea aprobării");
  });

  test("the client organisation approves the scope", async ({ browser }) => {
    client = await signInAndEnroll(browser, CLIENT_ADMIN.email);
    await expect(client.getByTestId("audits-card")).toContainText(AUDIT_TITLE);
    await client.getByRole("link", { name: AUDIT_TITLE }).click();
    await expect(client.getByText("Acces: organizație auditată")).toBeVisible();
    // The client cannot move the audit status or edit it.
    await expect(client.getByRole("button", { name: /^Treci la:/ })).toHaveCount(0);

    await client.getByRole("link", { name: "Domeniu", exact: true }).click();
    await client.getByRole("button", { name: "Aprobă domeniul" }).click();
    await expect(client.getByTestId("scope-approved")).toContainText("Aprobat");
    await expect(client.getByTestId("scope-approved")).toContainText("10.20.0.0/24");
  });

  test("lead documents an asset and records the authorization with a signed document", async () => {
    await lead.goto(`/ro${auditUrl}/assets`);
    await lead.getByRole("link", { name: "Adaugă activ" }).click();
    await lead.getByLabel("Numele activului").fill(ASSET_NAME);
    await lead.getByLabel("Tip", { exact: true }).selectOption({ label: "Server" });
    await lead.getByLabel("Adresă IP").fill("10.20.0.5");
    await lead.getByLabel("Mediu").selectOption({ label: "Producție" });
    await lead.getByLabel("Criticitate").selectOption({ label: "Ridicată" });
    await lead.getByRole("button", { name: "Salvează activul" }).click();
    const row = lead.getByTestId("asset-table").getByRole("row", { name: new RegExp(ASSET_NAME) });
    await expect(row).toContainText("Documentat de auditor");
    await expect(row).toContainText("Neverificat");

    await lead.getByRole("link", { name: "Autorizări", exact: true }).click();
    await lead.getByRole("button", { name: "Înregistrează o autorizare" }).click();
    await lead.getByLabel("Nume complet").fill("Ioana Director");
    await lead.getByLabel("Data emiterii").fill(isoDate());
    await lead.getByLabel("Valabilă de la").fill(isoDate());
    await lead.getByLabel("Valabilă până la").fill(isoDate(30));
    await lead.getByLabel(new RegExp(ASSET_NAME)).check();
    await lead.getByRole("button", { name: "Salvează autorizarea" }).click();
    const card = lead.getByTestId("authorization-1");
    await expect(card.getByTestId("authorization-status")).toHaveText("Ciornă");

    // A file whose content is not a PDF is rejected by the server.
    await card.getByLabel("Document semnat").setInputFiles({ name: "fals.pdf", mimeType: "application/pdf", buffer: Buffer.from("not a pdf") });
    await card.getByRole("button", { name: "Încarcă documentul" }).click();
    await expect(card.getByRole("alert")).toBeVisible();

    const pdf = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    await card.getByLabel("Document semnat").setInputFiles({ name: "autorizare-semnata.pdf", mimeType: "application/pdf", buffer: pdf });
    await card.getByRole("button", { name: "Încarcă documentul" }).click();
    await expect(card.getByTestId("authorization-documents")).toContainText("autorizare-semnata.pdf");
    await expect(card.getByTestId("authorization-documents")).toContainText("Curat");
    // Download through the web proxy: same bytes, forced attachment, sandboxed.
    const href = await card.getByRole("link", { name: "Descarcă" }).getAttribute("href");
    const download = await lead.request.get(href!);
    expect(download.status()).toBe(200);
    expect(download.headers()["content-disposition"]).toContain("attachment");
    expect(download.headers()["content-security-policy"]).toContain("sandbox");
    expect(Buffer.compare(await download.body(), pdf)).toBe(0);
    // The creator cannot approve their own authorization: the action is not offered (and the API refuses it).
    await expect(card.getByRole("button", { name: "Aprobă autorizarea" })).toHaveCount(0);

    // An infected upload is rejected by the antivirus: recorded, deleted, never downloadable.
    await card.getByLabel("Document semnat").setInputFiles({ name: "infectat.pdf", mimeType: "application/pdf", buffer: INFECTED_PDF });
    await card.getByRole("button", { name: "Încarcă documentul" }).click();
    const docs = card.getByTestId("authorization-documents");
    await expect(docs).toContainText("infectat.pdf");
    await expect(docs).toContainText("Infectat");
    await expect(docs.getByRole("link", { name: "Descarcă" })).toHaveCount(1);

    await card.getByRole("button", { name: "Trimite spre aprobare" }).click();
    await expect(card).toContainText(`Trimisă de ${LEAD.name}`);
  });

  test("the client proves control of the declared IP range (second approver confirms)", async ({ browser }) => {
    await client.goto("/ro/app/ownership");
    await expect(client.getByRole("heading", { level: 1, name: "Dovada controlului asupra activelor" })).toBeVisible();
    await client.getByLabel("Interval (CIDR)").fill("10.20.0.0/24");
    await client.getByLabel("Document justificativ").selectOption({ index: 1 });
    await client.getByLabel("Persoana autorizată").fill("Ioana Director");
    await client.getByLabel("Funcția").fill("Director general");
    await client.getByLabel("Declarație").fill("Confirm că intervalul 10.20.0.0/24 este operat de organizația noastră.");
    await client.getByRole("button", { name: "Trimite spre confirmare" }).click();
    const item = client.getByTestId("ip-10.20.0.0/24");
    await expect(item.getByTestId("ip-status")).toHaveText("Așteaptă confirmarea");
    // Four-eyes: the submitter cannot confirm their own attestation.
    await expect(item.getByRole("button", { name: "Confirmă" })).toHaveCount(0);

    const second = await signInAndEnroll(browser, CLIENT_ADMIN2.email);
    await second.goto("/ro/app/ownership");
    const pending = second.getByTestId("ip-10.20.0.0/24");
    await pending.getByRole("button", { name: "Confirmă" }).click();
    await expect(pending.getByTestId("ip-status")).toHaveText("Confirmat");
    await second.context().close();
  });

  test("client approves the authorization; the audit starts and the testing gate opens", async () => {
    await client.goto(`/ro${auditUrl}/authorizations`);
    const card = client.getByTestId("authorization-1");
    await card.getByRole("button", { name: "Aprobă autorizarea" }).click();
    await expect(card.getByTestId("authorization-status")).toHaveText("Activă");

    await lead.goto(`/ro${auditUrl}`);
    await lead.getByRole("button", { name: "Treci la: Aprobat" }).click();
    await expect(lead.getByTestId("audit-status")).toHaveText("Aprobat");
    await lead.getByRole("button", { name: "Treci la: În desfășurare" }).click();
    await expect(lead.getByTestId("audit-status")).toHaveText("În desfășurare");
    await expect(lead.getByText("Permisă de controlul de autorizare")).toBeVisible();
    // Sprint 04: technical checks now exist, only through the gated engine (copy updated).
    await expect(lead.getByText("Verificările tehnice rulează doar prin motorul autorizat", { exact: false })).toBeVisible();

    // English UI for the same audit.
    await lead.getByRole("group", { name: "Schimbă limba" }).getByRole("button", { name: "en" }).click();
    await expect(lead).toHaveURL(new RegExp(`/en${auditUrl}$`));
    await expect(lead.getByTestId("audit-status")).toHaveText("In progress");
    await expect(lead.getByText("Permitted by the authorization gate")).toBeVisible();
    await lead.getByRole("link", { name: "Scope", exact: true }).click();
    await expect(lead.getByRole("heading", { name: "Audit scope" })).toBeVisible();
  });

  test("the lead adds an independent reviewer; the reviewer is notified", async () => {
    await lead.goto(`/ro${auditUrl}/team`);
    await expect(lead.getByRole("heading", { name: "Echipa de audit" })).toBeVisible();
    await lead.getByLabel("Persoană").selectOption({ label: `${REVIEWER.name} (${REVIEWER.email})` });
    await lead.getByLabel("Rol", { exact: true }).selectOption({ label: "Reviewer" });
    await lead.getByRole("button", { name: "Adaugă în echipă" }).click();
    await expect(lead.getByTestId("team-list")).toContainText(REVIEWER.name);

    const { api } = await apiSession(REVIEWER.email);
    const res = await api.get("notifications");
    expect(res.status()).toBe(200);
    const page = await res.json();
    expect(page.items.some((n: { kind: string }) => n.kind === "audit_assigned")).toBe(true);
    await api.dispose();
  });

  test("asset inventory: client sees declared data; only the auditor records verification", async () => {
    await client.goto("/ro/app/assets");
    await expect(client.getByRole("heading", { level: 1, name: "Inventar active" })).toBeVisible();
    const clientRow = client.getByTestId("asset-table").getByRole("row", { name: new RegExp(ASSET_NAME) });
    await expect(clientRow).toContainText("Neverificat");
    await expect(clientRow.getByRole("button", { name: /Înregistrează verificarea/ })).toHaveCount(0);

    await lead.goto("/ro/app/assets");
    await lead.getByLabel("Tip", { exact: true }).selectOption({ label: "Server" });
    await lead.getByRole("button", { name: "Caută" }).click();
    await expect(lead).toHaveURL(/asset_type=server/);
    const row = lead.getByTestId("asset-table").getByRole("row", { name: new RegExp(ASSET_NAME) });
    await row.getByRole("button", { name: /Înregistrează verificarea/ }).click();
    await row.getByLabel("Metoda de verificare").fill("Configurație verificată împreună cu echipa IT a clientului.");
    await row.getByRole("button", { name: "Marchează ca verificat" }).click();
    await expect(row).toContainText("Verificat");
    await expect(row).toContainText("Documentat de auditor");
  });

  test("users of other organisations cannot see the audit", async ({ page }) => {
    await page.goto("/ro/login");
    await page.getByLabel("Adresă de email").fill("client.user@acme.example.com");
    await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
    await page.getByRole("button", { name: "Autentificare", exact: true }).click();
    await completeMfa(page, "client.user@acme.example.com"); // R34
    await expect(page).toHaveURL(/\/app\/client$/);
    const locale = new URL(page.url()).pathname.split("/")[1];
    // The API answers 404 for an unrelated organisation; the page renders "not found"
    // (with streaming, Next.js may keep HTTP 200 for the shell, so assert on content).
    await page.goto(`/${locale}${auditUrl}`);
    await expect(page.getByRole("heading", { name: /Pagina nu a fost găsită|Page not found/ })).toBeVisible();
    await expect(page.getByText(AUDIT_TITLE)).toHaveCount(0);
    for (const tab of ["scope", "authorizations", "assets"]) {
      await page.goto(`/${locale}${auditUrl}/${tab}`);
      await expect(page.getByRole("heading", { name: /Pagina nu a fost găsită|Page not found/ })).toBeVisible();
    }
    await page.goto(`/${locale}/app/audits`);
    await expect(page.getByText(AUDIT_TITLE)).toHaveCount(0);
  });

  test("platform administrator console lists the organisations and the link", async ({ browser }) => {
    test.setTimeout(90_000); // may wait up to one TOTP window (see below)
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto("/ro/login");
    await page.getByLabel("Adresă de email").fill(PLATFORM_ADMIN_EMAIL);
    await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
    await page.getByRole("button", { name: "Autentificare", exact: true }).click();
    await expect(page).toHaveURL(/\/ro\/mfa$/);
    // The API rejects reuse of a TOTP time step (replay protection): wait for a fresh code
    // if the enrollment in beforeAll happened within the current 30-second window.
    const wait = (adminTotpStep + 1) * 30_000 - Date.now();
    if (wait > 0) await page.waitForTimeout(wait + 500);
    await page.getByLabel("Cod de verificare").fill(totp(adminTotpSecret));
    await page.getByRole("button", { name: "Verifică" }).click();
    await expect(page).toHaveURL(/\/ro\/app\/(settings|auditor|client)$/);
    await page.getByRole("link", { name: "Administrare" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Administrarea platformei" })).toBeVisible();
    await expect(page.getByText(CLIENT_NAME).first()).toBeVisible();
    await page.getByRole("link", { name: "Legături", exact: true }).click();
    await expect(page.getByText(PROVIDER_NAME).first()).toBeVisible();
    await page.getByRole("link", { name: "Istoric", exact: true }).click();
    // Sprint 20: in plain words, the events being the same.
    await expect(page.locator("tr[data-action^='organization.']").getByText(/^(Crearea organizației|Legarea unei firme de audit la client)$/).first()).toBeVisible();
    await context.close();
  });

  test("a non-administrator cannot open the administration console", async () => {
    await lead.goto("/ro/app/admin");
    await expect(lead.getByRole("heading", { name: /Pagina nu a fost găsită/ })).toBeVisible();
    await expect(lead.getByRole("link", { name: "Administrare" })).toHaveCount(0);
  });
});
