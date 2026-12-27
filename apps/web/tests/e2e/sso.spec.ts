import { execFileSync } from "node:child_process";
import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, E2E_PASSWORD, IDP_CLIENT_ID, IDP_CLIENT_SECRET, IDP_ISSUER, SSO_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 13 — single sign-on through the UI, against the real stack and a test identity
 * provider on another origin (apps/api/tests/fake_idp.py; Keycloak has its own CI job).
 *
 * One administrator sets the connection up and tests it, another approves it. An auditor
 * with an account links the company account once, then signs in with it and the
 * authenticator, and reaches that organisation only. An invited person joins without a
 * password. The organisation then requires SSO. Strangers and outsiders are refused.
 * Disabling the connection ends the sessions it opened.
 *
 * The DNS proof of the domain is set by tests/e2e_prove_domain.py: there is no DNS zone here.
 */

const RUN = `s${Date.now().toString(36)}`;
const DOMAIN = `${RUN}.sso-e2e.example.com`;
const ANA = { email: `ana@${DOMAIN}`, name: "Ana Admin" };
const BOB = { email: `bob@${DOMAIN}`, name: "Bogdan Admin" };
const LIA = { email: `lia@${DOMAIN}`, name: "Lia Auditor" };
const NOU = { email: `nou@${DOMAIN}`, name: "Nora Nouă" };
const OUTSIDER = { email: `out@${RUN}.other-e2e.example.com`, name: "Oana Extern" };
const FIRM = `E2E Firma SSO ${RUN}`;
const OTHER = `E2E Altă firmă SSO ${RUN}`;
const NAME = `<img src=x onerror="window.__xss=1"> Cont ${RUN}`;
const DB = process.env.E2E_DATABASE_URL ?? "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit_e2e";

const xss = (p: Page) => p.evaluate(() => (window as unknown as { __xss?: number }).__xss);

async function open(browser: Browser): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/ro/login");
  return page;
}

async function password(page: Page, email: string): Promise<void> {
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
}

async function signIn(browser: Browser, email: string): Promise<Page> {
  const page = await open(browser);
  await password(page, email);
  await completeMfa(page, email);
  return page;
}

/** From the platform's sign-in page to the provider and back. */
async function companyAccount(page: Page, email: string, button = "Continue"): Promise<void> {
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByRole("button", { name: "Intră cu contul companiei" }).click();
  await expect(page).toHaveURL(new RegExp(`^${IDP_ISSUER}/authorize`));
  await expect(page.getByLabel("Email")).toHaveValue(email);
  await page.getByRole("button", { name: button }).click();
  await expect(page).toHaveURL(new RegExp(`^${WEB_URL}/ro/`));
}

test.describe.serial("Sprint 13 — single sign-on", () => {
  let ana: Page;
  let bob: Page;
  let lia: Page;
  let orgId = "";
  let otherId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    const session = await (await api.post("auth/login", { data: { email: SSO_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    expect(session.status).toBe("mfa_enrollment_required");
    const start = await (await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": session.csrf_token } })).json();
    await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": session.csrf_token }, data: { code: totp(start.secret) } });
    const csrf = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? session.csrf_token;
    const post = async (path: string, data: unknown) => {
      const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    orgId = (await post("organizations", { name: FIRM, slug: `e2e-sso-${RUN}`, kind: "provider" })).id;
    otherId = (await post("organizations", { name: OTHER, slug: `e2e-sso-other-${RUN}`, kind: "provider" })).id;
    for (const [org, u, role] of [
      [orgId, ANA, "org_admin"],
      [orgId, BOB, "org_admin"],
      [orgId, LIA, "auditor"],
      [otherId, OUTSIDER, "org_admin"],
    ] as const) {
      await post(`organizations/${org}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    // Lia also works for the other firm, with the same account.
    await post(`organizations/${otherId}/members`, { email: LIA.email, full_name: LIA.name, role: "auditor", initial_password: E2E_PASSWORD });
    await api.dispose();
    ana = await signIn(browser, ANA.email);
    bob = await signIn(browser, BOB.email);
  });

  test.afterAll(async () => {
    for (const p of [ana, bob, lia]) await p?.context().close();
  });

  const settings = () => `/ro/app/sso?org=${orgId}`;

  async function testConnection(page: Page, email: string): Promise<void> {
    await page.getByRole("button", { name: "Testează autentificarea" }).click();
    await expect(page).toHaveURL(new RegExp(`^${IDP_ISSUER}/authorize`));
    await page.getByLabel("Email").fill(email);
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByTestId("test-result")).toBeVisible();
  }

  test("before any connection the company account is not available", async ({ browser }) => {
    const page = await open(browser);
    await page.getByRole("button", { name: "Intră cu contul companiei" }).click();
    await expect(page.getByText("Introduceți adresa de email.")).toBeVisible();
    await page.getByLabel("Adresă de email").fill(LIA.email);
    await page.getByRole("button", { name: "Intră cu contul companiei" }).click();
    await expect(page.getByRole("main").getByRole("alert")).toContainText(DOMAIN);
    await page.context().close();
  });

  test("one administrator sets it up and tests it, another approves it", async () => {
    test.setTimeout(90_000);
    await ana.getByRole("link", { name: "Autentificare unică (SSO)" }).click();
    await expect(ana.getByTestId("no-connection")).toBeVisible();
    await expect(ana.getByTestId("redirect-uri")).toHaveText(`${WEB_URL}/api/v1/auth/sso/callback`);
    await ana.getByTestId("draft-new").locator("summary").click();
    const form = ana.getByTestId("draft-create");
    await form.getByLabel("Denumire *").fill(NAME);
    await form.getByLabel("Emitent (issuer) *").fill(IDP_ISSUER);
    await form.getByLabel("Identificator client (client ID) *").fill(IDP_CLIENT_ID);
    await form.getByLabel("Secret client (client secret) *").fill(IDP_CLIENT_SECRET);
    await form.getByLabel("Domenii de e-mail *").fill("gmail.com");
    await form.getByRole("button", { name: "Creează versiunea în lucru" }).click();
    await expect(form.getByRole("alert")).toContainText("serviciu public de e-mail");
    await form.getByLabel("Domenii de e-mail *").fill(DOMAIN);
    await form.getByRole("button", { name: "Creează versiunea în lucru" }).click();
    const draft = ana.getByTestId("draft");
    await expect(draft.getByText(NAME)).toBeVisible();
    expect(await xss(ana)).toBeUndefined();
    expect(await ana.content()).not.toContain(IDP_CLIENT_SECRET);

    // The domain has to be proven first.
    await draft.getByRole("button", { name: "Testează autentificarea" }).click();
    await expect(draft.getByRole("alert")).toContainText("nu este dovedit");
    await ana.getByLabel("Domeniu", { exact: true }).fill(DOMAIN);
    await ana.getByRole("button", { name: "Generează token" }).click();
    await expect(ana.getByTestId(`domain-${DOMAIN}`).getByTestId("record-value")).toBeVisible();
    execFileSync("uv", ["run", "python", "tests/e2e_prove_domain.py", orgId, DOMAIN], {
      cwd: "../api",
      env: { ...process.env, PYTHONPATH: ".", CA_ENVIRONMENT: "test", CA_DATABASE_URL: DB },
      stdio: "pipe",
    });
    await ana.goto(settings());

    // An account outside the domain fails, and the page says why.
    await testConnection(ana, "ana@somewhere-else.example.com");
    await expect(ana.getByTestId("test-result")).toContainText("nu aparține unui domeniu dovedit");
    await testConnection(ana, ANA.email);
    await expect(ana.getByTestId("test-result")).toContainText("Testul a reușit");
    await expect(ana.getByTestId("draft-waits")).toBeVisible();
    await expect(ana.getByTestId("approve")).toHaveCount(0);

    await bob.goto(settings());
    await bob.getByTestId("approve").getByRole("button").click();
    await expect(bob.getByTestId("active").getByText("În uz", { exact: true })).toBeVisible();
    await expect(bob.getByTestId("draft-new")).toBeVisible();
    await expect(bob.getByTestId("members")).toContainText("0 din 3");
  });

  test("an existing account is linked once, with password and authenticator", async ({ browser }) => {
    test.setTimeout(120_000);
    // Enrols the authenticator the usual way, with the password.
    const first = await signIn(browser, LIA.email);
    await first.context().close();
    lia = await open(browser);
    await companyAccount(lia, LIA.email);
    await expect(lia.getByTestId("sso-confirm")).toBeVisible();
    await expect(lia.getByRole("button", { name: "Intră cu contul companiei" })).toHaveCount(0);
    await password(lia, LIA.email);
    await completeMfa(lia, LIA.email);
    await expect(lia).toHaveURL(/\/link-account$/);
    await expect(lia.getByTestId("link-details")).toContainText(LIA.email);
    await expect(lia.getByText(FIRM)).toBeVisible();
    await lia.getByRole("button", { name: "Leagă contul" }).click();
    await expect(lia).toHaveURL(/\/app\/auditor$/);
    await lia.goto("/ro/app/settings");
    await expect(lia.getByTestId("identities")).toContainText(FIRM);
  });

  test("the company account and the authenticator open that organisation only", async ({ browser }) => {
    test.setTimeout(120_000);
    const page = await open(browser);
    await companyAccount(page, LIA.email);
    // The authenticator is always asked, whatever the provider did.
    await expect(page).toHaveURL(/\/ro\/mfa$/);
    await page.goto("/ro/app/auditor");
    await expect(page).toHaveURL(/\/ro\/mfa$/);
    await completeMfa(page, LIA.email);
    await expect(page.getByTestId("sso-session")).toBeVisible();
    await expect(page.getByTestId("org-name")).toHaveText(FIRM);
    expect((await page.request.get(`/api/v1/organizations/${orgId}`)).status()).toBe(200);
    expect((await page.request.get(`/api/v1/organizations/${otherId}`)).status()).toBe(404);
    expect((await lia.request.get(`/api/v1/organizations/${otherId}`)).status()).toBe(200);

    // "My sessions": Lia closes this one from the other browser.
    await lia.goto("/ro/app/settings");
    const row = lia.getByTestId("session-other").filter({ hasText: "Cu contul companiei" });
    await expect(row).toHaveCount(1);
    await row.getByRole("button", { name: "Închide sesiunea" }).click();
    await expect(row).toHaveCount(0);
    await page.goto("/ro/app/auditor");
    await expect(page).toHaveURL(/\/ro\/login$/);
    await page.context().close();
  });

  test("an invited person joins without a password", async ({ browser }) => {
    test.setTimeout(90_000);
    const csrf = (await ana.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
    const res = await ana.request.post(`/api/v1/organizations/${orgId}/invitations`, {
      headers: { "X-CSRF-Token": csrf, Origin: WEB_URL },
      data: { email: NOU.email, full_name: NOU.name, role: "auditor", locale: "ro" },
    });
    expect(res.status(), await res.text()).toBe(201);
    const page = await open(browser);
    await companyAccount(page, NOU.email);
    await expect(page).toHaveURL(/\/ro\/mfa$/);
    await completeMfa(page, NOU.email);
    await expect(page.getByTestId("user-name")).toHaveText(NOU.name);
    await page.goto("/ro/app/settings");
    await expect(page.getByTestId("no-password")).toBeVisible();
    await page.context().close();
  });

  test("strangers, a cancelled sign-in and outsiders are refused", async ({ browser }) => {
    test.setTimeout(90_000);
    const page = await open(browser);
    await companyAccount(page, `nimeni@${DOMAIN}`);
    await expect(page.getByTestId("sso-failed")).toBeVisible();
    await companyAccount(page, LIA.email, "Cancel");
    await expect(page.getByTestId("sso-failed")).toBeVisible();
    expect((await page.request.get("/api/v1/auth/session")).status()).toBe(401);
    await page.context().close();

    const out = await signIn(browser, OUTSIDER.email);
    await out.goto(settings());
    await expect(out.getByText(FIRM)).toHaveCount(0);
    expect((await out.request.get(`/api/v1/organizations/${orgId}/sso`)).status()).toBe(404);
    await out.context().close();
    expect((await lia.request.get(`/api/v1/organizations/${orgId}/sso`)).status()).toBe(403);
  });

  test("the organisation requires SSO; password sessions no longer open it", async ({ browser }) => {
    test.setTimeout(120_000);
    await ana.goto(settings());
    await ana.getByTestId("draft-new").locator("summary").click();
    const form = ana.getByTestId("draft-create");
    await form.getByLabel("SSO obligatoriu pentru această organizație").check();
    await form.getByRole("button", { name: "Creează versiunea în lucru" }).click(); // the stored secret stays
    await expect(ana.getByTestId("draft-edit")).toBeVisible();
    await testConnection(ana, ANA.email);
    await bob.goto(settings());
    await bob.getByTestId("approve").getByRole("button").click();
    await expect(bob.getByTestId("lift")).toBeVisible();

    await lia.goto("/ro/app/auditor");
    await expect(lia.getByTestId("sso-required")).toContainText(FIRM);
    await expect(lia.getByTestId("org-name")).toHaveText(OTHER);
    expect((await lia.request.get(`/api/v1/organizations/${orgId}`)).status()).toBe(404);
    // The administrators keep the password as a way back.
    expect((await ana.request.get(`/api/v1/organizations/${orgId}`)).status()).toBe(200);

    const page = await open(browser);
    await companyAccount(page, LIA.email);
    await completeMfa(page, LIA.email);
    await expect(page.getByTestId("org-name")).toHaveText(FIRM);

    // Disabling ends the sessions the connection opened, at once.
    await bob.getByTestId("disable").locator("summary").click();
    await bob.getByRole("button", { name: "Dezactivează acum" }).click();
    await expect(bob.getByTestId("no-connection")).toBeVisible();
    await page.goto("/ro/app/auditor");
    await expect(page).toHaveURL(/\/ro\/login$/);
    await page.context().close();
    await lia.goto("/ro/app/auditor");
    await expect(lia.getByTestId("sso-required")).toHaveCount(0);
  });

  test("the page works in English", async () => {
    await bob.goto(`/en/app/sso?org=${orgId}`);
    await expect(bob.getByRole("heading", { name: "Single sign-on (SSO)", level: 1 })).toBeVisible();
    await expect(bob.getByTestId("history")).toContainText("Connection disabled");
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(bob, { only: /\/sso/, atLeast: 1 });
  });
});
