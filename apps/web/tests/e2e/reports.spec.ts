import { expect, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { E2E_PASSWORD, REPORTS_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 06 — audit reporting through the UI, against the real stack: report creation,
 * version generation, auditor review, independent approval (four-eyes), test signature,
 * publication, client visibility, integrity check, compliance assessment and dashboard.
 *
 * Setup (organisations, members, an audit with an approved scope and authorization) goes
 * through the public API with the same browser sessions; every workflow step that a person
 * performs is done in the UI. The signature provider is the test-only sandbox
 * (CA_REPORT_SIGNATURE_PROVIDER=sandbox in playwright.config.ts): it is shown as not
 * qualified and without legal effect.
 */

const RUN = `r${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Raluca Raport" };
const REVIEWER = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Victor Verificator" };
const CADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Dana Client" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Emil Extern" };
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const CONCLUSION = "Concluzie: configurația necesită îmbunătățiri ușoare — ȘȚĂÎÂ.";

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

async function signIn(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
  await completeMfa(page, email); // R34: MFA for every account
  return page;
}

test.describe.serial("Sprint 06 — audit reporting", () => {
  let admin: Page;
  let lead: Page;
  let reviewer: Page;
  let client: Page;
  let outsider: Page;
  let auditId = "";
  let versionUrl = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    admin = await signInAndEnroll(browser, REPORTS_ADMIN_EMAIL);
    const csrf = (await admin.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
    const post = async (path: string, data: unknown) => {
      const res = await admin.request.post(`/api/v1/${path}`, { headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", { name: `E2E Firma Rapoarte ${RUN}`, slug: `e2e-rfirm-${RUN}`, kind: "provider" });
    const clientOrg = await post("organizations", { name: `E2E Client Rapoarte ${RUN}`, slug: `e2e-rclient-${RUN}`, kind: "client" });
    const other = await post("organizations", { name: `E2E Alt Client R ${RUN}`, slug: `e2e-rother-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [provider, REVIEWER, "auditor"],
      [clientOrg, CADMIN, "client_admin"],
      [other, OUTSIDER, "client_user"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });

    lead = await signInAndEnroll(browser, LEAD.email);
    reviewer = await signInAndEnroll(browser, REVIEWER.email);
    client = await signInAndEnroll(browser, CADMIN.email);
    outsider = await signIn(browser, OUTSIDER.email);
    const leadUser = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user;
    const reviewerUser = (await call<{ user: { id: string } }>(reviewer, "GET", "auth/session")).user;

    auditId = (
      await call<{ id: string }>(lead, "POST", "audits", {
        provider_organization_id: provider.id,
        client_organization_id: clientOrg.id,
        title: `Audit raportare ${RUN}`,
        lead_auditor_id: leadUser.id,
        start_date: isoDate(),
        end_date: isoDate(30),
      })
    ).id;
    const scope = await call<{ id: string }>(lead, "POST", `audits/${auditId}/scope/versions`, {
      objectives: "Evaluarea portalului și a controalelor organizaționale.",
      systems: ["Portal"],
      networks: [],
      domains: ["portal.rapoarte.example"],
      exclusions: [],
      frameworks: ["iso_27001", "nis2"],
      methodology: "OWASP WSTG",
    });
    await call(lead, "POST", `audits/${auditId}/scope/versions/${scope.id}/submit`);
    await call(client, "POST", `audits/${auditId}/scope/versions/${scope.id}/approve`, {});
    const asset = await call<{ id: string }>(client, "POST", `organizations/${clientOrg.id}/assets`, {
      name: `portal-${RUN}`,
      asset_type: "web_application",
      hostname: "portal.rapoarte.example",
      environment: "production",
      criticality: "high",
    });
    const authz = await call<{ id: string }>(lead, "POST", `audits/${auditId}/authorizations`, {
      client_signatory_name: "Dana Client",
      provider_responsible_user_id: leadUser.id,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [asset.id],
    });
    await call(lead, "POST", `audits/${auditId}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(client, "POST", `audits/${auditId}/authorizations/${authz.id}/approve`);
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) {
      await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    }
    // Independent reviewer of the team (never the lead auditor).
    await call(lead, "POST", `audits/${auditId}/team`, { user_id: reviewerUser.id, role: "reviewer" });
  });

  test.afterAll(async () => {
    for (const p of [admin, lead, reviewer, client, outsider]) await p?.context().close();
  });

  test("lead auditor creates a report and generates a draft version", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/reports`);
    await expect(lead.getByRole("heading", { name: "Rapoarte", level: 2 })).toBeVisible();
    await expect(lead.getByTestId("signature-provider")).toContainText("fără efect juridic");
    const create = lead.getByTestId("create-report");
    await create.getByLabel("Tip de raport").selectOption("technical");
    await create.getByRole("button", { name: "Creează raportul" }).click();
    await expect(lead.getByTestId("report-technical")).toBeVisible();
    await lead.getByTestId("report-technical").getByRole("link", { name: "Raport tehnic" }).click();
    await expect(lead.getByTestId("versions-empty")).toBeVisible();
    await lead.getByTestId("generate-version").getByRole("button", { name: "Generează versiunea" }).click();
    await expect(lead.getByTestId("version-1")).toBeVisible();
    await expect(lead.getByTestId("version-1").getByTestId("version-status")).toHaveText("Ciornă");
    await lead.getByTestId("version-1").getByRole("link", { name: /v1/ }).click();
    await expect(lead).toHaveURL(/\/versions\/[0-9a-f-]{36}$/);
    versionUrl = lead.url().replace(/^https?:\/\/[^/]+\/ro/, "");
    await expect(lead.getByTestId("snapshot-sha")).toHaveText(/^[0-9a-f]{64}$/);
    // Draft preview in a sandboxed frame, marked as draft.
    const frame = lead.getByTestId("report-preview");
    await expect(frame).toHaveAttribute("sandbox", "");
    await expect(lead.frameLocator('[data-testid="report-preview"]').getByText("CIORNĂ").first()).toBeVisible();
    // Sprint 06.1: the draft was rendered by a render job, listed on the page.
    await lead.reload();
    await expect(lead.locator('[data-testid="render-job"][data-kind="draft"]').first()).toHaveAttribute("data-status", "COMPLETED");
  });

  test("auditor text and review; the lead auditor cannot approve", async () => {
    await lead.goto(`/ro${versionUrl}`);
    const edit = lead.getByTestId("edit-text");
    await edit.getByLabel("Concluzia auditorului").fill(CONCLUSION);
    await edit.getByRole("button", { name: "Salvează textul" }).click();
    await expect(edit.getByRole("status")).toBeVisible();
    await lead.getByTestId("action-submit").getByRole("button").click();
    await expect(lead.getByTestId("version-status")).toHaveText("Revizia auditorului");
    await lead.getByTestId("action-complete_review").getByRole("button").click();
    await expect(lead.getByTestId("version-status")).toHaveText("Aprobare reviewer");
    // The lead auditor is not the independent reviewer: no approval control.
    await expect(lead.getByTestId("action-approve")).toHaveCount(0);
  });

  test("reviewer approval needs the audit in review; then the final PDF is fixed", async () => {
    await reviewer.goto(`/ro${versionUrl}`);
    await reviewer.getByTestId("action-approve").getByRole("button").click();
    await expect(reviewer.getByTestId("action-approve")).toContainText("revizie sau finalizat");
    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    await reviewer.reload();
    await reviewer.getByTestId("action-approve").getByRole("button").click();
    // Sprint 06.1: approval renders, converts to PDF/A and runs veraPDF in a render job;
    // the version becomes APPROVED only when that job completes (seconds, not instant).
    await expect(reviewer.getByTestId("version-status")).toHaveText("Aprobată", { timeout: 30_000 });
    await expect(reviewer.getByTestId("pdf-sha")).toHaveText(/^[0-9a-f]{64}$/);
    // Sprint 06.1: the approval was a render job; the final PDF passed PDF/A-2b validation.
    await expect(reviewer.locator('[data-testid="render-job"][data-kind="approval"]')).toHaveAttribute("data-status", "COMPLETED");
    const pdfa = process.env.E2E_PDFA_VALIDATION === "off" ? "NOT_EXECUTED" : "PASSED";
    await expect(reviewer.getByTestId("version-meta").getByTestId("pdfa-status")).toHaveAttribute("data-status", pdfa);
    const sha = (await reviewer.getByTestId("pdf-sha").textContent())!.trim();
    const pdf = await reviewer.request.get(await reviewer.getByTestId("download-pdf").getAttribute("href").then((h) => h!));
    expect(pdf.status()).toBe(200);
    expect(pdf.headers()["x-content-sha256"]).toBe(sha);
    expect(pdf.headers()["content-disposition"]).toContain("attachment");
    expect((await pdf.body()).subarray(0, 5).toString()).toBe("%PDF-");
    await reviewer.getByTestId("verify-link").click();
    const checks = reviewer.getByTestId("verify-result");
    await expect(checks).toContainText("Hash-ul setului de date");
    await expect(checks.getByText("FAIL")).toHaveCount(0);
  });

  test("client does not see the approved but unpublished report", async () => {
    await client.goto(`/ro/app/audits/${auditId}/reports`);
    await expect(client.getByTestId("reports-empty")).toHaveText("Nu există încă rapoarte publicate.");
    const res = await client.request.get(`/api/v1/audits/${auditId}/reports`);
    expect(await res.json()).toEqual([]);
  });

  test("test signature (not qualified) and publication", async () => {
    await lead.goto(`/ro${versionUrl}`);
    await expect(lead.getByTestId("no-signature")).toBeVisible();
    const sign = lead.getByTestId("action-sign");
    await sign.getByRole("button").click();
    // Without the confirmation of the exact document nothing is requested.
    await expect(lead.getByTestId("version-status")).toHaveText("Aprobată");
    await sign.getByRole("checkbox").check();
    await expect(sign).toContainText(/SHA-256 [0-9a-f]{64}/);
    await sign.getByRole("button").click();
    await expect(lead.getByTestId("version-status")).toHaveText("Semnată");
    await expect(lead.getByTestId("sig-qualified")).toHaveText("Necalificată");
    await expect(lead.getByTestId("signatures")).toContainText("Efect juridic: none");
    await lead.getByTestId("action-publish").getByRole("button").click();
    await expect(lead.getByTestId("version-status")).toHaveText("Publicată");
    await expect(lead.getByTestId("events")).toContainText("SIGNED → PUBLISHED");
  });

  test("client sees the published version read-only and downloads the PDF", async () => {
    await client.goto(`/ro/app/audits/${auditId}/reports`);
    await expect(client.getByTestId("report-technical").getByTestId("version-status")).toHaveText("Publicată");
    await client.goto(`/ro${versionUrl}`);
    await expect(client.getByTestId("version-status")).toHaveText("Publicată");
    await expect(client.getByTestId("edit-text")).toHaveCount(0);
    await expect(client.getByTestId("review-items")).toHaveCount(0);
    await expect(client.getByTestId("events")).toHaveCount(0);
    await expect(client.frameLocator('[data-testid="report-preview"]').getByText(CONCLUSION)).toBeVisible();
    const pdf = await client.request.get(await client.getByTestId("download-pdf").getAttribute("href").then((h) => h!));
    expect(pdf.status()).toBe(200);
    // The client cannot modify anything.
    const csrf = (await client.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
    const apiPath = `/api/v1${versionUrl.replace(/^\/app/, "")}`;
    const patch = await client.request.patch(apiPath, { headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, data: { auditor_conclusion: "x" } });
    expect(patch.status()).toBe(403);
  });

  test("other organisations get 404", async () => {
    await outsider.goto(`/ro/app/audits/${auditId}/reports`);
    await expect(outsider.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    const api = await outsider.request.get(`/api/v1/audits/${auditId}/reports`);
    expect(api.status()).toBe(404);
  });

  test("compliance assessment is recorded with history; the client has no access", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/reports/compliance`);
    await expect(lead.getByTestId("catalog").locator('[data-framework="iso_27001"]')).toHaveText("Catalog INCOMPLET");
    // Sprint 17: each control has its own page, and this conclusion needs a source and a
    // recommendation.
    await lead.getByTestId("framework-iso_27001").getByRole("link").click();
    await lead.getByTestId("control-A.5.1").getByRole("link").click();
    const form = lead.getByTestId("assess-control");
    await form.getByLabel("Stare").selectOption("PARTIALLY_COMPLIANT");
    await form.getByLabel("Justificare *").fill("Politica există, dar nu este aprobată formal.");
    await form.getByLabel("Recomandare *").fill("Aprobați formal politica.");
    await form.getByRole("button", { name: "Adaugă un interviu sau o inspecție" }).click();
    await form.getByLabel("Când").fill(isoDate(-1));
    await form.getByLabel("Cu cine sau unde").fill("Responsabil securitate");
    await form.getByLabel("Ce ați constatat").fill("Politica nu are semnătura conducerii.");
    await form.getByRole("button", { name: "Salvează evaluarea" }).click();
    await expect(lead.getByTestId("assessments")).toContainText("Parțial conform");
    await lead.goto(`/ro/app/audits/${auditId}/reports/compliance`);
    await expect(lead.getByTestId("assessments")).toContainText("Parțial conform");
    await client.goto(`/ro/app/audits/${auditId}/reports/compliance`);
    await expect(client.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
  });

  test("dashboard counts per status, in Romanian and English", async () => {
    await lead.goto("/ro/app/reports");
    await expect(lead.getByRole("heading", { name: "Rapoarte", level: 1 })).toBeVisible();
    await expect(lead.getByTestId("bucket-published")).toHaveText("1");
    await expect(lead.getByTestId("bucket-in_work")).toHaveText("0");
    await client.goto("/en/app/reports");
    await expect(client.getByRole("heading", { name: "Reports", level: 1 })).toBeVisible();
    await expect(client.getByTestId("bucket-published")).toHaveText("1");
    await expect(client.getByTestId("bucket-in_review")).toHaveText("0");
  });

  test("a correction creates version 2; version 1 stays published", async () => {
    const reports = await call<{ id: string }[]>(lead, "GET", `audits/${auditId}/reports`);
    await lead.goto(`/en/app/audits/${auditId}/reports/${reports[0].id}`);
    const gen = lead.getByTestId("generate-version");
    await gen.getByRole("button", { name: "Generate version" }).click();
    await expect(gen.getByText("This field is required.").or(gen.locator("[role=alert], .text-destructive")).first()).toBeVisible();
    await gen.getByLabel("Reason for the correction *").fill("Correction after the client's remarks.");
    await gen.getByRole("button", { name: "Generate version" }).click();
    await expect(lead.getByTestId("version-2").getByTestId("version-status")).toHaveText("Draft");
    await expect(lead.getByTestId("version-1").getByTestId("version-status")).toHaveText("Published");
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(lead, { only: /reports|compliance/, atLeast: 4 });
    await crawlAccessible(client, { only: /reports/, atLeast: 2 });
  });
});
