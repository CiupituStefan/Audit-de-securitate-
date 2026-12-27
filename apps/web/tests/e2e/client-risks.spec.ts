import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, CLIENT_RISK_ADMIN_EMAIL, E2E_PASSWORD, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 14 — a client's risks across two audits, through the UI and against the real
 * stack (synthetic data).
 *
 * The first firm rates a risk; completing the audit shows what stays open and puts it in
 * the client's list. The owner records progress, proposes a date and declares the
 * treatment done; the administrator decides and shares the risk with a second firm's
 * audit. That team takes it over and rates it again; the list then shows both levels
 * under the same number. The client never changes a level, the first firm never sees the
 * list, the second firm never learns the first one's name, and an outsider gets nothing.
 */

const RUN = `k${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Ana Lead" };
const REVIEWER = { email: `rev.${RUN}@firm-e2e.example.com`, name: "Rita Reviewer" };
const LEAD2 = { email: `lead2.${RUN}@second-e2e.example.com`, name: "Dan Lead" };
const REVIEWER2 = { email: `rev2.${RUN}@second-e2e.example.com`, name: "Ioana Reviewer" };
const ADMIN = { email: `admin.${RUN}@client-e2e.example.com`, name: "Corina Admin" };
const OWNER = { email: `owner.${RUN}@client-e2e.example.com`, name: "Oana Owner" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Otto Extern" };
const FIRM = `E2E Firma K ${RUN}`;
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

test.describe.serial("Sprint 14 — a client's risks across audits", () => {
  let lead: Page;
  let reviewer: Page;
  let lead2: Page;
  let reviewer2: Page;
  let admin: Page;
  let owner: Page;
  let outsider: Page;
  let clientId = "";
  let first = "";
  let second = "";
  let entryUrl = "";
  let entryId = "";
  const ids: Record<string, string> = {};

  /** An audit with an approved scope and authorization, moved to IN_PROGRESS. */
  async function runningAudit(by: Page, rev: Page, providerId: string, title: string): Promise<string> {
    const leadId = (await call<{ user: { id: string } }>(by, "GET", "auth/session")).user.id;
    const reviewerId = (await call<{ user: { id: string } }>(rev, "GET", "auth/session")).user.id;
    const audit = await call<{ id: string }>(by, "POST", "audits", {
      provider_organization_id: providerId,
      client_organization_id: clientId,
      title,
      lead_auditor_id: leadId,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    const base = `audits/${audit.id}`;
    await call(by, "POST", `${base}/team`, { user_id: reviewerId, role: "reviewer" });
    const scope = await call<{ id: string }>(by, "POST", `${base}/scope/versions`, {
      objectives: "Evaluarea riscurilor.",
      systems: ["Server de fișiere"],
      networks: [],
      domains: ["files.client.example"],
      exclusions: [],
      frameworks: ["iso_27001"],
      methodology: "Interviuri",
    });
    await call(by, "POST", `${base}/scope/versions/${scope.id}/submit`);
    await call(admin, "POST", `${base}/scope/versions/${scope.id}/approve`, {});
    const authz = await call<{ id: string }>(by, "POST", `${base}/authorizations`, {
      client_signatory_name: ADMIN.name,
      provider_responsible_user_id: leadId,
      issued_on: isoDate(),
      valid_from: isoDate(),
      valid_until: isoDate(30),
      asset_ids: [ids.asset],
    });
    await call(by, "POST", `${base}/authorizations/${authz.id}/documents`, undefined, {
      file: { name: "autorizare.pdf", mimeType: "application/pdf", buffer: PDF },
    });
    await call(admin, "POST", `${base}/authorizations/${authz.id}/approve`);
    for (const to of ["PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"]) await call(by, "POST", `${base}/transitions`, { to_status: to });
    return audit.id;
  }

  /** The firm's published methodology and the audit's register. */
  async function register(by: Page, providerId: string, auditId: string): Promise<void> {
    const m = await call<{ id: string; versions: { id: string }[] }>(by, "POST", `organizations/${providerId}/risk-methodologies`, { name: `Metodologie ${RUN}`, from_starter: true });
    const at = `risk-methodologies/${m.id}/versions/${m.versions[0].id}`;
    const draft = await call<{ revision: number }>(by, "GET", at);
    await call(by, "POST", `${at}/publish`, { revision: draft.revision });
    await call(by, "POST", `audits/${auditId}/risk-register`, { methodology_version_id: m.versions[0].id });
  }

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    const session = await (await api.post("auth/login", { data: { email: CLIENT_RISK_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    let csrf: string = session.csrf_token;
    if (session.status !== "authenticated") {
      expect(session.status).toBe("mfa_enrollment_required");
      const start = await (await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": csrf } })).json();
      await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": csrf }, data: { code: totp(start.secret) } });
    }
    csrf = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? csrf;
    const post = async (path: string, data: unknown) => {
      const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const firm = await post("organizations", { name: FIRM, slug: `e2e-kfirm-${RUN}`, kind: "provider" });
    const firm2 = await post("organizations", { name: `E2E Altă firmă ${RUN}`, slug: `e2e-kfirm2-${RUN}`, kind: "provider" });
    const client = await post("organizations", { name: `E2E Client K ${RUN}`, slug: `e2e-kclient-${RUN}`, kind: "client" });
    const other = await post("organizations", { name: `E2E Alt Client K ${RUN}`, slug: `e2e-kother-${RUN}`, kind: "client" });
    for (const [org, u, role] of [
      [firm, LEAD, "lead_auditor"],
      [firm, REVIEWER, "auditor"],
      [firm2, LEAD2, "lead_auditor"],
      [firm2, REVIEWER2, "auditor"],
      [client, ADMIN, "client_admin"],
      [client, OWNER, "client_user"],
      [other, OUTSIDER, "client_admin"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    for (const p of [firm, firm2]) await post(`organizations/${p.id}/clients`, { client_organization_id: client.id });
    await api.dispose();
    clientId = client.id;
    ids.firm = firm.id;
    ids.firm2 = firm2.id;
    [lead, reviewer, lead2] = await Promise.all([LEAD, REVIEWER, LEAD2].map((u) => signInAndEnroll(browser, u.email)));
    [reviewer2, admin, outsider] = await Promise.all([REVIEWER2, ADMIN, OUTSIDER].map((u) => signInAndEnroll(browser, u.email)));
    owner = await signIn(browser, OWNER.email);
    const asset = await call<{ id: string }>(admin, "POST", `organizations/${clientId}/assets`, {
      name: `files-${RUN}`,
      asset_type: "web_application",
      hostname: "files.client.example",
      environment: "production",
      criticality: "high",
    });
    ids.asset = asset.id;
    ids.owner = (await call<{ user: { id: string } }>(owner, "GET", "auth/session")).user.id;
    first = await runningAudit(lead, reviewer, ids.firm, `Primul audit ${RUN}`);
    await register(lead, ids.firm, first);
    const risk = await call<{ id: string; version: number }>(lead, "POST", `audits/${first}/risks`, { title: XSS });
    const rated = await call<{ version: number }>(lead, "POST", `audits/${first}/risks/${risk.id}/ratings`, {
      version: risk.version,
      kind: "inherent",
      likelihood: 5,
      impact: 4,
      rationale: "Fără copii de rezervă offline.",
    });
    await call(lead, "PATCH", `audits/${first}/risks/${risk.id}`, {
      version: rated.version,
      treatment: "mitigate",
      treatment_plan: "Copii offline.",
      owner_user_id: ids.owner,
      due_date: isoDate(20),
    });
    const reg = await call<{ version: number }>(lead, "GET", `audits/${first}/risk-register`);
    await call(lead, "POST", `audits/${first}/risk-register/share`, { version: reg.version });
    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead, "POST", `audits/${first}/transitions`, { to_status: to });
  });

  test.afterAll(async () => {
    for (const p of [lead, reviewer, lead2, reviewer2, admin, owner, outsider]) await p?.context().close();
  });

  test("completing the audit shows what stays open and fills the client's list", async () => {
    await admin.goto("/ro/app/client-risks");
    await expect(admin.getByTestId("client-risks-empty")).toBeVisible();
    await reviewer.goto(`/ro/app/audits/${first}`);
    const before = reviewer.getByTestId("before-completion");
    await expect(before).toContainText("intră în lista de riscuri a clientului");
    await expect(before).toContainText("RSK-001");
    await reviewer.getByRole("button", { name: "Treci la: Finalizat" }).click();
    await expect.poll(async () => (await call<{ status: string }>(reviewer, "GET", `audits/${first}`)).status).toBe("COMPLETED");
    await admin.reload();
    const row = admin.getByTestId("client-risk-CRK-001");
    await expect(row).toContainText("critic");
    await expect(row).toContainText(OWNER.name);
    expect(await admin.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    await row.getByRole("link").click();
    await expect(admin).toHaveURL(/\/client-risks\/[0-9a-f-]{36}$/);
    entryUrl = new URL(admin.url()).pathname;
    entryId = entryUrl.split("/").pop()!;
  });

  test("the owner reports progress, asks for a new date and declares the treatment done", async () => {
    await owner.goto(entryUrl);
    await expect(owner.getByTestId("client-risk-level")).toHaveText("critic");
    await expect(owner.getByTestId("client-risk-edit")).toHaveCount(0);
    const form = owner.getByTestId("client-risk-update");
    const updates = owner.getByTestId("client-risk-updates");
    await form.getByLabel("Ce consemnați").selectOption("due_date");
    await form.getByLabel("Termen nou").fill(isoDate(60));
    await form.getByLabel("Descriere").fill("Furnizorul întârzie.");
    await form.getByRole("button", { name: "Consemnează" }).click();
    await expect(updates).toContainText("de decis");
    // Nothing moves until the administrator decides.
    await expect(owner.getByTestId("client-risk-due")).toHaveText(isoDate(20));
    await admin.goto(entryUrl);
    await admin.getByTestId("date-decision").getByRole("button", { name: "Salvează decizia" }).click();
    await expect(admin.getByTestId("client-risk-due")).toHaveText(isoDate(60));
    const edit = admin.getByTestId("client-risk-edit");
    await edit.getByLabel("Plan de tratare").fill("Copii offline, testate lunar.");
    await edit.getByRole("button", { name: "Salvează" }).click();
    await expect(admin.getByTestId("client-risk-plan")).toHaveText("Copii offline, testate lunar.");
    await owner.reload();
    await owner.getByTestId("client-risk-update").getByLabel("Ce consemnați").selectOption("done");
    await owner.getByTestId("client-risk-update").getByLabel("Descriere").fill("Planul este aplicat.");
    await owner.getByTestId("client-risk-update").getByRole("button", { name: "Consemnează" }).click();
    await expect(owner.getByTestId("follow-status")).toHaveText("tratare declarată încheiată");
    // A declaration, not an assessment: the level stays the one of the audit.
    await expect(owner.getByTestId("client-risk-level")).toHaveText("critic");
    // The firm of the finished audit learns nothing about what the client did since.
    const frozen = (await call<{ risks: { due_date: string; treatment_plan: string }[] }>(lead, "GET", `audits/${first}/risk-register`)).risks;
    expect(frozen[0].due_date).toBe(isoDate(20));
    expect(frozen[0].treatment_plan).toBe("Copii offline.");
  });

  test("the administrator shares the risk; the second firm assesses it again", async () => {
    test.setTimeout(120_000);
    second = await runningAudit(lead2, reviewer2, ids.firm2, `Al doilea audit ${RUN}`);
    expect(await call<unknown[]>(lead2, "GET", `audits/${second}/client-risks`)).toEqual([]);
    await admin.goto("/ro/app/client-risks");
    await admin.getByLabel("Alege CRK-001").check();
    await admin.getByTestId("share-audit").selectOption(second);
    await admin.getByTestId("share-submit").click();
    await expect.poll(async () => (await call<unknown[]>(lead2, "GET", `audits/${second}/client-risks`)).length).toBe(1);

    await register(lead2, ids.firm2, second);
    await lead2.goto(`/ro/app/audits/${second}/risks`);
    const carried = lead2.getByTestId("carried-CRK-001");
    await expect(carried).toContainText("auditul altei firme");
    await expect(carried).toContainText("Planul este aplicat.");
    await expect(lead2.getByText(FIRM)).toHaveCount(0);
    await carried.getByTestId("pick-risk").click();
    await carried.getByRole("link", { name: "Evaluat aici ca RSK-001" }).click();
    await expect(lead2.getByTestId("risk-origin")).toContainText("CRK-001");
    await expect(lead2.getByTestId("risk-status")).toHaveText("identificat");
    await lead2.getByTestId("rate-likelihood").selectOption("2");
    await lead2.getByTestId("rate-impact").selectOption("3");
    await lead2.getByTestId("rate-rationale").fill("Copiile offline sunt testate.");
    await lead2.getByTestId("rate-submit").click();
    await expect(lead2.getByTestId("risk-status")).toHaveText("evaluat");
    await lead2.getByTestId("register-share").click();
    await expect(lead2.getByTestId("register-status")).toHaveText("Partajat cu clientul");
    for (const to of ["EVIDENCE_COLLECTION", "REVIEW"]) await call(lead2, "POST", `audits/${second}/transitions`, { to_status: to });
    await call(reviewer2, "POST", `audits/${second}/transitions`, { to_status: "COMPLETED" });
    await admin.goto(entryUrl);
    const timeline = admin.getByTestId("client-risk-timeline");
    await expect(timeline.getByRole("listitem")).toHaveCount(2);
    await expect(timeline).toContainText("mai scăzut");
    await expect(timeline).toContainText("altă metodologie");
    await expect(admin.getByTestId("client-risk-level")).not.toHaveText("critic");
    await expect(admin.getByTestId("follow-status")).toHaveText("deschis");
  });

  test("the client downloads its list; nobody else reaches it", async () => {
    const res = await owner.request.get(`/api/v1/organizations/${clientId}/client-risks/record?locale=ro`);
    expect(res.status()).toBe(200);
    const html = await res.text();
    expect(html).toContain("CRK-001");
    expect(html).not.toContain("<img src=x");
    const base = `organizations/${clientId}/client-risks`;
    for (const p of [lead, lead2, outsider]) {
      expect([403, 404]).toContain(await status(p, "GET", base));
      expect([403, 404]).toContain(await status(p, "GET", `${base}/${entryId}`));
      expect([403, 404]).toContain(await status(p, "GET", `${base}/record`));
    }
    expect(await status(outsider, "GET", `audits/${second}/client-risks`)).toBe(404);
    await outsider.goto(entryUrl);
    await expect(outsider.getByTestId("client-risk-level")).toHaveCount(0);
    // The owner reports, but does not decide; the client's list has no way to set a level.
    const entry = await call<{ version: number }>(owner, "GET", `${base}/${entryId}`);
    expect(await status(owner, "PATCH", `${base}/${entryId}`, { version: entry.version, treatment_plan: "x" })).toBe(403);
    expect(await status(admin, "PATCH", `${base}/${entryId}`, { version: entry.version, level: "low" })).toBe(422);
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(admin, { only: /client-risks/, atLeast: 2 });
    await crawlAccessible(owner, { only: /client-risks/, atLeast: 2 });
    await crawlAccessible(lead2, { only: /client-risks|risks/, atLeast: 2 });
  });
});
