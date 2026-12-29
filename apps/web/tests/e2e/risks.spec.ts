import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, E2E_PASSWORD, RISK_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 09 — organisational risk register through the UI, against the real stack
 * (synthetic data).
 *
 * The lead publishes a methodology from the synthetic 5×5 starter, creates the audit's
 * register, adds a risk (hostile text), rates it (the level comes from the frozen
 * matrix), plans the treatment with a client owner, links a compliance gap as evidence
 * (the risk does not change) and shares the register. The client owner comments,
 * proposes a treatment that the lead applies, and asks to accept the risk; above the threshold the lead cannot decide
 * and the independent reviewer approves (four eyes). The risk-register report renders;
 * another tenant gets 404. Nothing is created, rated or closed automatically.
 */

const RUN = `r${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Radu Lead" };
const REVIEWER = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Rita Reviewer" };
const OWNER = { email: `owner.${RUN}@client-e2e.example.com`, name: "Oana Owner" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Otto Extern" };
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const XSS = `<img src=x onerror="window.__xss=1"> Ransomware ${RUN}`;

function isoDate(offsetDays = 0): string {
  return new Date(Date.now() + offsetDays * 86_400_000)
    .toISOString()
    .slice(0, 10);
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

async function status(
  page: Page,
  method: string,
  path: string,
  data?: unknown,
): Promise<number> {
  const csrf =
    (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ??
    "";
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
  await page
    .getByRole("button", { name: "Autentificare", exact: true })
    .click();
  await expect(page).toHaveURL(/\/ro\/mfa$/);
  await page
    .getByRole("button", { name: "Generează cheia de configurare" })
    .click();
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
  await page
    .getByRole("button", { name: "Autentificare", exact: true })
    .click();
  await completeMfa(page, email);
  return page;
}

test.describe.serial("Sprint 09 — risk register", () => {
  let lead: Page;
  let reviewer: Page;
  let owner: Page;
  let outsider: Page;
  let auditId = "";
  let riskId = "";
  let methodologyId = "";
  let clientOrgId = "";
  let leadUserId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    const admin = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    let session = await (await admin.post("auth/login", { data: { email: RISK_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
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
    const provider = await post("organizations", { name: `E2E Firma R ${RUN}`, slug: `e2e-rfirm-${RUN}`, kind: "provider" });
    const other = await post("organizations", { name: `E2E Alt Client R ${RUN}`, slug: `e2e-rother-${RUN}`, kind: "client" });
    const clientOrg = await post("organizations", { name: `E2E Riscuri SA ${RUN}`, slug: `e2e-rclient-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [provider, REVIEWER, "auditor"],
      [clientOrg, OWNER, "client_admin"],
      [other, OUTSIDER, "client_user"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await admin.dispose();
    clientOrgId = clientOrg.id;

    lead = await signInAndEnroll(browser, LEAD.email);
    reviewer = await signInAndEnroll(browser, REVIEWER.email);
    owner = await signInAndEnroll(browser, OWNER.email);
    outsider = await signIn(browser, OUTSIDER.email);
    const leadUser = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user;
    const reviewerUser = (await call<{ user: { id: string } }>(reviewer, "GET", "auth/session")).user;
    leadUserId = leadUser.id;
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientOrg.id,
      title: `Audit riscuri ${RUN}`,
      lead_auditor_id: leadUser.id,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    auditId = audit.id;
    await call(lead, "POST", `audits/${auditId}/team`, { user_id: reviewerUser.id, role: "reviewer" });
  });

  test.afterAll(async () => {
    for (const p of [lead, reviewer, owner, outsider]) await p?.context().close();
  });

  test("the lead publishes a methodology from the synthetic starter", async () => {
    await lead.goto("/ro/app/risk-methodologies");
    await expect(lead.getByRole("heading", { name: "Metodologii de risc", level: 1 })).toBeVisible();
    await lead.getByTestId("methodology-new").click();
    await lead.getByTestId("methodology-name").fill(`Metodologie ${RUN}`);
    await lead.getByTestId("methodology-create").click();
    await expect(lead).toHaveURL(/\/ro\/app\/risk-methodologies\/[0-9a-f-]{36}$/);
    methodologyId = lead.url().split("/").pop()!;
    await expect(lead.getByTestId("methodology-status")).toHaveText("ciornă");
    await expect(lead.getByTestId("methodology-matrix")).toBeVisible();
    await lead.getByTestId("methodology-publish").click();
    await expect(lead.getByTestId("methodology-status")).toHaveText("publicată");
    await expect(lead.getByTestId("methodology-save")).toHaveCount(0);
  });

  test("the lead creates the register, adds and rates a risk, plans it and shares it", async () => {
    await lead.goto(`/ro/app/audits/${auditId}/risks`);
    await lead.getByTestId("register-create").click();
    await expect(lead.getByTestId("register-status")).toHaveText("Intern");
    await expect(lead.getByTestId("risks-empty")).toBeVisible();
    await lead.getByTestId("risk-new").click();
    await lead.getByTestId("risk-title").fill(XSS);
    await lead.getByTestId("risk-create").click();
    const row = lead.getByTestId("risk-row-RSK-001");
    await expect(row).toBeVisible();
    await row.getByRole("link").first().click();
    await expect(lead).toHaveURL(/rid=[0-9a-f-]{36}/);
    riskId = new URL(lead.url()).searchParams.get("rid")!;
    await expect(lead.getByTestId("risk-status")).toHaveText("identificat");
    // Level preview read from the frozen matrix; saving records the rating.
    await lead.getByTestId("rate-likelihood").selectOption("5");
    await lead.getByTestId("rate-impact").selectOption("4");
    await expect(lead.getByTestId("rate-preview")).toContainText("critic");
    await lead.getByTestId("rate-rationale").fill("Fără copii de rezervă offline.");
    await lead.getByTestId("rate-submit").click();
    await expect(lead.getByTestId("risk-inherent")).toContainText("critic");
    await expect(lead.getByTestId("risk-status")).toHaveText("evaluat");
    await lead.getByTestId("risk-edit").click();
    await lead.getByTestId("risk-treatment").selectOption("mitigate");
    await lead.getByTestId("risk-owner").selectOption({ label: OWNER.name });
    await lead.getByTestId("risk-plan-input").fill("Copii offline și EDR.");
    await lead.getByTestId("risk-due").fill(isoDate(20));
    await lead.getByTestId("risk-save").click();
    await expect(lead.getByTestId("risk-plan")).toHaveText("Copii offline și EDR.");
    await lead.getByTestId("risk-move-to").selectOption("TREATMENT_PLANNED");
    await lead.getByTestId("risk-move").click();
    await expect(lead.getByTestId("risk-status")).toHaveText("tratare planificată");
    // A compliance gap is linked as evidence from the suggestions: the risk does not change.
    await call(lead, "POST", `audits/${auditId}/compliance/assessments`, {
      framework: "iso_27001",
      control_id: "A.8.13",
      status: "NON_COMPLIANT",
      justification: "Copiile de rezervă nu sunt testate.",
      recommendation: "Testați o restaurare în fiecare trimestru.",
    });
    await lead.reload();
    const pick = lead.getByTestId("source-pick");
    const option = pick.locator("option", { hasText: "A.8.13" });
    await pick.selectOption({ label: (await option.textContent())!.trim() });
    await lead.getByTestId("source-add").click();
    await expect(lead.getByTestId("risk-sources")).toContainText("A.8.13");
    await expect(lead.getByTestId("risk-inherent")).toContainText("critic");
    await expect(lead.getByTestId("risk-status")).toHaveText("tratare planificată");
    await lead.getByTestId("register-share").click();
    await expect(lead.getByTestId("register-status")).toHaveText("Partajat cu clientul");
    await expect(lead.getByTestId("heat-inherent").locator('[data-cell="5-4"]')).toHaveText("1");
    expect(await lead.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  });

  test("the client owner comments and asks to accept; four eyes decide", async () => {
    await owner.goto(`/ro/app/audits/${auditId}/risks?rid=${riskId}`);
    await expect(owner.getByTestId("risk-panel")).toBeVisible();
    await expect(owner.getByTestId("rate-submit")).toHaveCount(0);
    expect(await owner.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    await owner.getByTestId("update-body").fill("Bugetul vine în trimestrul următor.");
    await owner.getByTestId("update-submit").click();
    await expect(owner.getByTestId("risk-updates")).toContainText("Bugetul vine");
    // The owner proposes a treatment; nothing changes until the lead applies it.
    await owner.getByTestId("update-kind").selectOption("treatment_proposal");
    await owner.getByTestId("update-treatment").selectOption("transfer");
    await owner.getByTestId("update-body").fill("Poliță de asigurare cibernetică.");
    await owner.getByTestId("update-submit").click();
    await expect(owner.getByTestId("risk-updates")).toContainText("Poliță de asigurare");
    await lead.reload();
    await expect(lead.getByTestId("risk-plan")).toHaveText("Copii offline și EDR.");
    await lead.getByTestId("update-apply").click();
    await expect(lead.getByTestId("risk-plan")).toHaveText("Poliță de asigurare cibernetică.");
    await owner.reload();
    await owner.getByTestId("accept-justification").fill("Cost prea mare acum.");
    await owner.getByTestId("accept-request").click();
    await expect(owner.getByTestId("risk-acceptances")).toContainText("în așteptarea aprobării");
    // The lead never decides an acceptance (not the independent reviewer).
    expect(await status(lead, "POST", `audits/${auditId}/risks/${riskId}/acceptance/decision`, { decision: "approve" })).toBe(403);
    await reviewer.goto(`/ro/app/audits/${auditId}/risks?rid=${riskId}`);
    await expect(reviewer.getByTestId("accept-decision")).toBeVisible();
    await reviewer.getByTestId("accept-note").fill("Acceptat până la buget.");
    await reviewer.getByTestId("accept-approve").click();
    await expect(reviewer.getByTestId("risk-status")).toHaveText("acceptat");
    await owner.reload();
    await expect(owner.getByTestId("risk-acceptances")).toContainText("aprobată");
  });

  test("the risk-register report renders; other tenants get 404", async () => {
    test.setTimeout(90_000);
    const scope = await call<{ id: string }>(lead, "POST", `audits/${auditId}/scope/versions`, {
      objectives: "Evaluarea riscurilor organizaționale.",
      systems: ["Server de fișiere"],
      networks: [],
      domains: ["files.riscuri.example"],
      exclusions: [],
      frameworks: ["iso_27001"],
      methodology: "Interviuri",
    });
    await call(lead, "POST", `audits/${auditId}/scope/versions/${scope.id}/submit`);
    await call(owner, "POST", `audits/${auditId}/scope/versions/${scope.id}/approve`, {});
    const asset = await call<{ id: string }>(owner, "POST", `organizations/${clientOrgId}/assets`, {
      name: `files-${RUN}`,
      asset_type: "web_application",
      hostname: "files.riscuri.example",
      environment: "production",
      criticality: "high",
    });
    const authz = await call<{ id: string }>(lead, "POST", `audits/${auditId}/authorizations`, {
      client_signatory_name: "Oana Owner",
      provider_responsible_user_id: leadUserId,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [asset.id],
    });
    await call(lead, "POST", `audits/${auditId}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(owner, "POST", `audits/${auditId}/authorizations/${authz.id}/approve`);
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) {
      await call(lead, "POST", `audits/${auditId}/transitions`, { to_status: to });
    }
    await lead.goto(`/ro/app/audits/${auditId}/reports`);
    const create = lead.getByTestId("create-report");
    await create.getByLabel("Tip de raport").selectOption("risk_register");
    await create.getByRole("button", { name: "Creează raportul" }).click();
    await lead.getByTestId("report-risk_register").getByRole("link").first().click();
    await lead.getByTestId("generate-version").getByRole("button", { name: "Generează versiunea" }).click();
    await lead.getByTestId("version-1").getByRole("link", { name: /v1/ }).click();
    const preview = lead.frameLocator('[data-testid="report-preview"]');
    await expect(preview.getByText("Harta riscurilor").first()).toBeVisible();
    await expect(preview.getByText("RSK-001", { exact: false }).first()).toBeVisible();
    // Other tenants: nothing exists for them.
    expect(await status(outsider, "GET", `audits/${auditId}/risk-register`)).toBe(404);
    expect(await status(outsider, "GET", `audits/${auditId}/risks/${riskId}`)).toBe(404);
    expect(await status(outsider, "GET", `risk-methodologies/${methodologyId}`)).toBe(404);
    // The client never sees the internal history or the methodology library.
    expect(await status(owner, "GET", `audits/${auditId}/risks/${riskId}/history`)).toBe(404);
    expect(await status(owner, "GET", `risk-methodologies/${methodologyId}`)).toBe(404);
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(lead, { only: /risk/, atLeast: 4 });
    await crawlAccessible(owner, { only: /risk/, atLeast: 2 });
  });
});
