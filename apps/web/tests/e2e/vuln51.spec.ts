import { expect, test, type Browser, type Page } from "@playwright/test";
import { E2E_PASSWORD, INTEL_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 05.1 — module catalogue, offline EPSS import, risk model validation and the
 * software inventory pages, through the UI against the real stack.
 *
 * The EPSS file used here is built in the test and names only a CVE that is not in the
 * catalogue: the import path (validation, provenance, history) runs for real, while no
 * score of the CVEs used by vuln.spec.ts changes. The real FIRST file subset is imported
 * by apps/api/tests/test_vuln_epss_import.py. A software inventory collection needs a
 * local agent on a server; that flow (signed task, batches, provenance, guards) is covered
 * by apps/api/tests/test_vuln_inventory.py — here only the pages and their access rules.
 */

const RUN = `i${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Ioana Inventar" };
const CADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Sorin Client" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Mara Extern" };
const ASSET = `srv-inv-${RUN}`;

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
  await expect(page).toHaveURL(/\/ro\/app\//);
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

test.describe.serial("Sprint 05.1 — inventory, EPSS import, risk validation, catalogue", () => {
  let admin: Page;
  let lead: Page;
  let client: Page;
  let outsider: Page;
  let auditId = "";
  let clientOrgId = "";
  let assetId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    // The administrator enrols through the UI; organisations and members are then created
    // through the public API with that same browser session.
    admin = await signInAndEnroll(browser, INTEL_ADMIN_EMAIL);
    const csrf = (await admin.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
    const post = async (path: string, data: unknown) => {
      const res = await admin.request.post(`/api/v1/${path}`, { headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", { name: `E2E Firma Inv ${RUN}`, slug: `e2e-ifirm-${RUN}`, kind: "provider" });
    const other = await post("organizations", { name: `E2E Alt Client I ${RUN}`, slug: `e2e-iother-${RUN}`, kind: "client" });
    const clientOrg = await post("organizations", { name: `E2E Inventar SA ${RUN}`, slug: `e2e-iclient-${RUN}`, kind: "client" });
    clientOrgId = clientOrg.id;
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [clientOrg, CADMIN, "client_admin"],
      [other, OUTSIDER, "client_user"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });

    lead = await signInAndEnroll(browser, LEAD.email);
    client = await signInAndEnroll(browser, CADMIN.email);
    outsider = await signIn(browser, OUTSIDER.email);
    const leadUser = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user;
    auditId = (
      await call<{ id: string }>(lead, "POST", "audits", {
        provider_organization_id: provider.id,
        client_organization_id: clientOrg.id,
        title: `Audit inventar ${RUN}`,
        lead_auditor_id: leadUser.id,
        start_date: isoDate(),
        end_date: isoDate(30),
      })
    ).id;
    assetId = (
      await call<{ id: string }>(client, "POST", `organizations/${clientOrg.id}/assets`, {
        name: ASSET,
        asset_type: "server",
        ip_address: "10.40.0.5",
        environment: "production",
        criticality: "high",
      })
    ).id;
  });

  test.afterAll(async () => {
    for (const p of [admin, lead, client, outsider]) await p?.context().close();
  });

  test("module catalogue: limited modules are never shown as available", async () => {
    await lead.goto("/ro/app/auditor");
    const badge = (key: string) => lead.locator(`[data-module="${key}"]`);
    await expect(badge("vulnerabilities")).toHaveText("Limitat");
    await expect(badge("risk")).toHaveText("Limitat");
    await expect(badge("technicalAudit")).toHaveText("Limitat");
    // Sprint 06 — controlled update: reports and compliance are LIMITED, signature PLANNED.
    await expect(badge("compliance")).toHaveText("Limitat");
    await expect(badge("reports")).toHaveText("Limitat");
    await expect(badge("signature")).toHaveText("Planificat");
    await expect(badge("auth")).toHaveText("Disponibil");
    await lead.goto("/en/app/auditor");
    await expect(badge("vulnerabilities")).toHaveText("Limited");
  });

  test("risk model validation: 13 scenarios, both versions, not calibrated", async () => {
    await lead.goto("/ro/app/vulnerabilities/risk-validation");
    await expect(lead.getByRole("heading", { level: 1, name: "Validarea modelului de risc" })).toBeVisible();
    await expect(lead.getByText("Validare metodologică, nu calibrare statistică", { exact: false })).toBeVisible();
    await expect(lead.getByTestId("rv-summary")).toContainText("13 scenarii");
    await expect(lead.getByTestId("rv-summary")).toContainText("Toate rezultatele corespund");
    await expect(lead.getByTestId("rv-scenarios").locator("> li")).toHaveCount(13);
    await expect(lead.getByTestId("rv-models")).toContainText("cyberaudit-risk/1");
    await expect(lead.getByTestId("rv-models")).toContainText("cyberaudit-risk/2");
    // Missing data is not turned into a false number: S12 stays UNKNOWN in both versions.
    await expect(lead.getByTestId("rv-S12-v1").getByTestId("risk-level")).toHaveText("Necunoscut");
    await expect(lead.getByTestId("rv-S12-v2").getByTestId("risk-level")).toHaveText("Necunoscut");
    await expect(lead.getByTestId("rv-limits")).toContainText("Modelul nu este calibrat");
    // Sprint 05.2: scenario titles and explanations follow the interface language.
    await expect(lead.getByTestId("rv-S12")).toContainText("CVSS lipsă");
    await expect(lead.getByTestId("rv-S12")).toContainText("nu se inventează niciun scor");
    await lead.goto("/en/app/vulnerabilities/risk-validation");
    await expect(lead.getByTestId("rv-S12")).toContainText("Missing CVSS");
    await expect(lead.getByTestId("rv-S12-v2").getByTestId("risk-level")).toHaveText("Unknown");
    // The EPSS import page is not offered to a non-administrator.
    await expect(lead.getByRole("link", { name: "Import EPSS" })).toHaveCount(0);
    await lead.goto("/ro/app/vulnerabilities/epss-import");
    await expect(lead.getByText("Această pagină este disponibilă doar administratorilor platformei.")).toBeVisible();
    await expect(lead.getByTestId("epss-import")).toHaveCount(0);
    const res = await lead.request.post("/api/v1/admin/vulnerability-feeds/epss/import", { headers: { Origin: WEB_URL } });
    expect([401, 403]).toContain(res.status());
  });

  test("EPSS offline import: refused file recorded as failed, valid file imported with provenance", async () => {
    await admin.goto("/ro/app/vulnerabilities/epss-import");
    await expect(admin.getByRole("heading", { level: 1, name: "Import EPSS" })).toBeVisible();
    const form = admin.getByTestId("epss-import");
    await form.getByLabel(/Fișier EPSS/).setInputFiles({ name: "bad.csv", mimeType: "text/csv", buffer: Buffer.from("cve,epss\nCVE-2099-0001,0.1\n") });
    await form.getByRole("button", { name: "Validează și importă" }).click();
    await expect(form.getByText("Fișierul EPSS a fost respins (missing_metadata)", { exact: false })).toBeVisible();
    await admin.reload();
    await expect(admin.getByTestId("epss-run-failed").first()).toContainText("Lipsește linia model_version/score_date");
    await expect(admin.getByTestId("epss-run-failed").first()).toContainText("bad.csv");

    const csv = `#model_version:v2025.03.14,score_date:${isoDate(-1)}T00:00:00+0000\ncve,epss,percentile\nCVE-2099-0001,0.01234,0.5\n`;
    await form.getByLabel(/Fișier EPSS/).setInputFiles({ name: `epss-${RUN}.csv`, mimeType: "text/csv", buffer: Buffer.from(csv) });
    await form.getByRole("button", { name: "Validează și importă" }).click();
    const ok = admin.getByTestId("epss-run-succeeded").filter({ hasText: `epss-${RUN}.csv` });
    await expect(ok).toBeVisible({ timeout: 15_000 });
    await expect(ok).toContainText("Import fișier");
    await expect(ok).toContainText(isoDate(-1));
    await expect(ok).toContainText("1 CVE necunoscute");
  });

  test("inventory pages: provider guidance, client view, collected rows read-only", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/technical`);
    await lead.getByRole("link", { name: "Inventar software" }).click();
    await expect(lead).toHaveURL(new RegExp(`/audits/${auditId}/technical/inventory$`));
    await expect(lead.getByText("SOFTWARE_INVENTORY_READONLY", { exact: false })).toBeVisible();
    await expect(lead.getByText("Nicio colectare de inventar încă.")).toBeVisible();
    await client.goto(`/ro/app/audits/${auditId}/technical/inventory`);
    await expect(client.getByText("Colectările de inventar rulează numai cu autorizarea", { exact: false })).toBeVisible();
    await client.goto(`/ro/app/assets/${assetId}?org=${clientOrgId}`);
    await expect(client.getByRole("heading", { name: "Inventar software colectat (agent)" })).toBeVisible();
    await expect(client.getByText("Nu există pachete colectate de agent pentru acest activ.")).toBeVisible();
    // A person can never declare the agent source by hand.
    const sources = client.getByTestId("software-form").getByLabel("Sursa versiunii").locator("option");
    await expect(sources).not.toContainText(["Colectat de agent"]);
    await lead.goto(`/en/app/audits/${auditId}/technical/inventory`);
    await expect(lead.getByRole("heading", { name: "Software inventory" })).toBeVisible();
  });

  test("another organisation cannot read the inventory collections", async () => {
    await outsider.goto(`/ro/app/audits/${auditId}/technical/inventory`);
    await expect(outsider.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    for (const path of [`audits/${auditId}/technical/inventory-collections`, `organizations/${clientOrgId}/assets/${assetId}/inventory-collections`]) {
      const res = await outsider.request.get(`/api/v1/${path}`);
      expect(res.status(), path).toBe(404);
    }
  });
});
