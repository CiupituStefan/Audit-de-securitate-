import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, E2E_PASSWORD, VULN_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 05 — vulnerability intelligence through the UI, against the real stack.
 *
 * The CVE data are the real NVD record of CVE-2021-41773 and a real CISA KEV extract,
 * imported offline by the webServer command (`app.cli vuln-import`); no feed is contacted
 * and no scan of any kind is executed. Organisations, users and the audit are created
 * through the public API; the vulnerability workflow is driven through the UI.
 */

const RUN = `v${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Vlad Vulnerabil" };
const CADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Ana Client" };
const CADMIN2 = { email: `ciso.${RUN}@client-e2e.example.com`, name: "Mihai Securitate" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Radu Extern" };
const ASSET = `web-vuln-${RUN}`;
const CVE = "CVE-2021-41773";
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
  await completeMfa(page, email); // R34: MFA for every account
  return page;
}

test.describe.serial("Sprint 05 — vulnerability intelligence", () => {
  let lead: Page;
  let client: Page;
  let client2: Page;
  let outsider: Page;
  let auditId = "";
  let clientOrgId = "";
  let assetId = "";
  let matchUrl = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    const admin = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    let session = await (await admin.post("auth/login", { data: { email: VULN_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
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
    const provider = await post("organizations", { name: `E2E Firma Vuln ${RUN}`, slug: `e2e-vfirm-${RUN}`, kind: "provider" });
    const other = await post("organizations", { name: `E2E Alt Client V ${RUN}`, slug: `e2e-vother-${RUN}`, kind: "client" });
    const clientOrg = await post("organizations", { name: `E2E Vuln SA ${RUN}`, slug: `e2e-vclient-${RUN}`, kind: "client" });
    clientOrgId = clientOrg.id;
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [clientOrg, CADMIN, "client_admin"],
      [clientOrg, CADMIN2, "client_admin"],
      [other, OUTSIDER, "client_user"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await admin.dispose();

    lead = await signInAndEnroll(browser, LEAD.email);
    client = await signInAndEnroll(browser, CADMIN.email);
    client2 = await signInAndEnroll(browser, CADMIN2.email);
    outsider = await signIn(browser, OUTSIDER.email);
    const leadUser = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user;
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientOrg.id,
      title: `Audit vulnerabilități ${RUN}`,
      lead_auditor_id: leadUser.id,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    auditId = audit.id;
    const asset = await call<{ id: string }>(client, "POST", `organizations/${clientOrg.id}/assets`, {
      name: ASSET,
      asset_type: "server",
      ip_address: "10.30.0.5",
      environment: "production",
      criticality: "high",
    });
    assetId = asset.id;
  });

  test.afterAll(async () => {
    for (const p of [lead, client, client2, outsider]) await p?.context().close();
  });

  test("CVE catalogue shows provenance, published CVSS and feed state", async () => {
    await lead.getByRole("link", { name: "Vulnerabilități", exact: true }).click();
    await expect(lead).toHaveURL(/\/ro\/app\/vulnerabilities$/);
    await expect(lead.getByRole("heading", { level: 1, name: "Informații despre vulnerabilități" })).toBeVisible();
    // A file import is not a full synchronisation: the NVD source is not shown as current.
    await expect(lead.getByTestId("feed-nvd")).toContainText("Nesincronizate niciodată");
    // Manual synchronisation is not offered to a non-administrator.
    await expect(lead.getByTestId("manual-sync")).toHaveCount(0);
    await lead.getByLabel("Identificator CVE sau text").fill(CVE);
    await lead.getByRole("button", { name: "Caută" }).click();
    const row = lead.getByTestId("cve-table").getByRole("row").filter({ hasText: CVE });
    await expect(row).toContainText("9.8");
    await expect(row.getByTestId("kev")).toBeVisible();
    await row.getByRole("link", { name: CVE }).click();
    await expect(lead.getByText("Scorul CVSS de bază descrie vulnerabilitatea în general. Nu este riscul organizației dumneavoastră.")).toBeVisible();
    await expect(lead.getByTestId("cvss-metrics")).toContainText("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    await expect(lead.getByTestId("cvss-metrics")).toContainText("Valid");
    await expect(lead.getByTestId("cpe-ranges")).toContainText("http_server");
  });

  test("client declares software and business context; correlation proposes, never confirms", async () => {
    await client.goto(`/ro/app/assets/${assetId}?org=${clientOrgId}`);
    await expect(client.getByRole("heading", { level: 1, name: ASSET })).toBeVisible();
    const sw = client.getByTestId("software-form");
    await sw.getByLabel("Producător").fill("Apache");
    await sw.getByLabel("Produs *").fill("HTTP Server");
    await sw.getByLabel("Versiune").fill("2.4.49");
    await sw.getByLabel("CPE").fill("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*");
    // A client cannot claim an auditor verification: only client sources are offered.
    await expect(sw.getByLabel("Sursa versiunii").locator("option")).toHaveText(["Declarat de client", "Document al clientului"]);
    await sw.getByRole("button", { name: "Adaugă software" }).click();
    await expect(client.getByTestId("software-list")).toContainText("2.4.49");
    const ctx = client.getByTestId("context-form");
    await ctx.getByLabel("Expunere").selectOption("internet_facing");
    await ctx.getByLabel("Impact operațional").selectOption("high");
    await ctx.getByLabel("Motivul modificării").fill("Server public de producție.");
    await ctx.getByRole("button", { name: "Salvează contextul" }).click();
    await expect(client.getByTestId("business-context")).toContainText("Expus la internet");

    await lead.goto(`/ro/app/audits/${auditId}/vulnerabilities`);
    await expect(lead.getByText("Corelarea doar propune candidați.", { exact: false })).toBeVisible();
    await lead.getByTestId("correlate").getByRole("button", { name: "Rulează corelarea" }).click();
    const match = lead.getByTestId(`match-${CVE}`);
    await expect(match).toBeVisible();
    await expect(match.getByTestId("match-class")).toHaveText("Potrivire potențială");
    await expect(match.getByTestId("vuln-status")).toHaveText("Potrivire potențială");
    // Nothing is shown to the client before the auditor confirms it.
    await client.goto(`/ro/app/audits/${auditId}/vulnerabilities`);
    await expect(client.getByTestId("matches-empty")).toHaveText("Nicio vulnerabilitate nu a fost confirmată pentru activele dumneavoastră.");
    await match.getByRole("link", { name: CVE }).click();
    await expect(lead).toHaveURL(/\/vulnerabilities\/[0-9a-f-]{36}$/);
    matchUrl = new URL(lead.url()).pathname.replace(/^\/ro/, "");
  });

  test("auditor confirms with justification and saves an explainable assessment", async () => {
    const decision = lead.getByTestId("decision-form");
    await decision.getByRole("button", { name: "Salvează decizia" }).click();
    await expect(decision.getByText("Acest câmp este obligatoriu.")).toBeVisible();
    await decision.getByLabel("Decizie").selectOption("CONFIRMED");
    await decision.getByLabel("Justificare *").fill("Versiunea 2.4.49 confirmată din configurația furnizată de client.");
    await decision.getByRole("button", { name: "Salvează decizia" }).click();
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Confirmată");
    const preview = lead.getByTestId("risk-preview");
    await expect(preview).toContainText("Listat în CISA KEV");
    await preview.getByRole("button", { name: "Salvează evaluarea" }).click();
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Risc evaluat");
    const latest = lead.getByTestId("latest-assessment");
    await expect(latest.getByTestId("risk-level")).toHaveText("Critic");
    await expect(latest).toContainText("cyberaudit-risk/1+model1");
    await expect(latest).toContainText("inputs_sha256");
  });

  test("exception requires a second client administrator (four-eyes)", async () => {
    await client.goto(`/ro${matchUrl}`);
    const form = client.getByTestId("exception-form");
    await form.getByLabel("Tip").selectOption("temporary_exception");
    await form.getByLabel("Persoana responsabilă *").fill(CADMIN.name);
    await form.getByLabel("Motiv *").fill("Fereastra de mentenanță este programată luna viitoare.");
    // The request has to be answered before the page is left, or the browser drops it.
    const asked = client.waitForResponse((r) => r.request().method() === "POST" && /\/exceptions$/.test(r.url()));
    await form.getByRole("button", { name: "Solicită excepție" }).click();
    expect((await asked).ok()).toBe(true);
    await client.goto(`/ro/app/audits/${auditId}/vulnerabilities/exceptions`);
    await expect(client.getByTestId("exception-status")).toHaveText("În așteptarea aprobării");
    await expect(client.getByText("Ați solicitat această excepție", { exact: false })).toBeVisible();
    await expect(client.getByTestId("exception-decision")).toHaveCount(0);
    await client2.goto(`/ro/app/audits/${auditId}/vulnerabilities/exceptions`);
    const decide = client2.getByTestId("exception-decision");
    await decide.getByLabel("Justificare *").fill("Aprobat pentru 90 de zile, cu revizuire lunară.");
    await decide.getByRole("button", { name: "Salvează decizia" }).click();
    await expect(client2.getByTestId("exception-status")).toHaveText("Activă");
  });

  test("remediation, client declaration, evidence-based retest and closure", async () => {
    await lead.goto(`/ro${matchUrl}`);
    const rem = lead.getByTestId("remediation-form");
    await rem.getByLabel("Recomandare *").fill("Actualizați Apache HTTP Server la 2.4.51 sau mai nou.");
    await rem.getByRole("button", { name: "Solicită remedierea" }).click();
    await expect(lead.getByTestId("remediation")).toContainText("P1 – urgentă");

    await client.goto(`/ro${matchUrl}`);
    await expect(client.getByTestId("match-cve")).toHaveText(CVE);
    const progress = client.getByTestId("progress-form");
    await progress.getByLabel("Actualizare").selectOption("DECLARED_FIXED");
    await progress.getByLabel("Notă *").fill("Actualizat la 2.4.58 în fereastra de mentenanță.");
    await progress.getByRole("button", { name: "Salvează actualizarea" }).click();
    await expect(client.getByTestId("vuln-status").first()).toHaveText("Pregătită pentru retestare");
    // A declaration alone does not close anything.
    await expect(client.getByTestId("close-form")).toHaveCount(0);
    // Sprint 07: the operational lifecycle shows IMPLEMENTED, never VERIFIED, after a client declaration.
    await expect(client.getByTestId("lifecycle-status")).toHaveText("Implementată");
    await expect(client.getByTestId("remediation-request-retest")).toHaveCount(0);

    await lead.goto(`/ro${matchUrl}`);
    const upload = lead.getByTestId("document-form");
    await upload.getByLabel("Fișier *").setInputFiles({ name: "retest.pdf", mimeType: "application/pdf", buffer: PDF });
    await upload.getByRole("button", { name: "Încarcă documentul" }).click();
    await expect(lead.getByTestId("documents")).toContainText("retest.pdf");
    await lead.reload();
    const retest = lead.getByTestId("retest-form");
    await retest.getByLabel("Rezultat").selectOption("FIXED");
    await retest.getByLabel("Metodă").selectOption("document_review");
    await retest.getByLabel("Document doveditor").selectOption({ label: "retest.pdf" });
    await retest.getByLabel("Ce a fost verificat *").fill("Bannerul și pachetul instalat indică 2.4.58.");
    await retest.getByRole("button", { name: "Salvează retestarea" }).click();
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Retestată");
    // Sprint 07: VERIFIED only after the auditor's retest with evidence.
    await expect(lead.getByTestId("lifecycle-status")).toHaveText("Verificată");
    const close = lead.getByTestId("close-form");
    await close.getByLabel("Notă de închidere *").fill("Remediere verificată prin retestare documentată.");
    await close.getByRole("button", { name: "Închide vulnerabilitatea" }).click();
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Închisă");
    const timeline = lead.getByTestId("timeline");
    for (const ev of ["Corelat", "Decizie", "Risc evaluat", "Excepție aprobată", "Remediere solicitată", "Retestare", "Închisă"]) {
      await expect(timeline).toContainText(ev);
    }
  });

  test("English interface and organisation dashboard limited to one organisation", async () => {
    await lead.goto(`/en${matchUrl}`);
    await expect(lead.getByTestId("vuln-status").first()).toHaveText("Closed");
    await expect(lead.getByRole("heading", { name: "Risk assessment" })).toBeVisible();
    await client.goto(`/ro/app/vulnerabilities/dashboard`);
    await expect(client.getByTestId("dashboard-org")).toContainText(`E2E Vuln SA ${RUN}`);
    await expect(client.getByTestId("dashboard-incomplete")).toContainText("NVD nu a fost niciodată sincronizat complet.");
  });

  test("another organisation cannot open the vulnerability", async () => {
    const matchId = matchUrl.split("/").pop();
    for (const path of [matchUrl, `/app/audits/${auditId}/vulnerabilities`, `/app/audits/${auditId}/vulnerabilities/exceptions`]) {
      await outsider.goto(`/ro${path}`);
      await expect(outsider.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    }
    for (const path of [`audits/${auditId}/vulnerabilities`, `audits/${auditId}/vulnerabilities/${matchId}`, `organizations/${clientOrgId}/vulnerability-dashboard`]) {
      const res = await outsider.request.get(`/api/v1/${path}`);
      expect(res.status(), path).toBe(404);
    }
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(lead, { only: /vulnerabilities|assets/, atLeast: 5 });
    await crawlAccessible(client, { only: /vulnerabilities|assets/, atLeast: 4 });
  });
});
