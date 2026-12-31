import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { expect, request, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible } from "./a11y";
import { API_URL, E2E_PASSWORD, RETENTION_ADMIN_EMAIL, WEB_URL } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

/**
 * Sprint 12 — retention, legal hold and disposal through the UI, against the real stack
 * (synthetic data).
 *
 * Two administrators of a provider: one writes the policy, the other approves it. Two
 * cancelled audits hold one working file each. A disposal list proposes both; a hold is
 * placed on one of them; the second administrator approves; one file is deleted, the
 * other kept. Lifting the hold takes two people. The client sees the hold without its
 * reason and what was deleted. Other roles and tenants get nothing.
 *
 * The closing dates are moved back by tests/e2e_backdate.py: years cannot be waited for.
 */

const RUN = `r${Date.now().toString(36)}`;
const ANA = { email: `ana.${RUN}@firm-e2e.example.com`, name: "Ana Admin" };
const BOB = { email: `bob.${RUN}@firm-e2e.example.com`, name: "Bogdan Admin" };
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Lia Lead" };
const CLIENT = { email: `cli.${RUN}@client-e2e.example.com`, name: "Clara Client" };
const OUTSIDER = { email: `out.${RUN}@other-e2e.example.com`, name: "Oana Extern" };
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const REASON = `<img src=x onerror="window.__xss=1"> Litigiu în curs ${RUN}`;
const DB = process.env.E2E_DATABASE_URL ?? "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit_e2e";

function isoDate(offsetDays = 0): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);
}

function backdate(auditId: string): void {
  execFileSync("uv", ["run", "python", "tests/e2e_backdate.py", auditId, "6"], {
    cwd: "../api",
    env: { ...process.env, PYTHONPATH: ".", CA_ENVIRONMENT: "test", CA_DATABASE_URL: DB },
    stdio: "pipe",
  });
}

async function send(page: Page, method: string, path: string, data?: unknown, multipart?: Record<string, unknown>) {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  return page.request.fetch(`/api/v1/${path}`, {
    method,
    headers: { "X-CSRF-Token": csrf, Origin: WEB_URL },
    ...(data !== undefined ? { data } : {}),
    ...(multipart ? { multipart: multipart as never } : {}),
  });
}

async function call<T = Record<string, unknown>>(...args: Parameters<typeof send>): Promise<T> {
  const res = await send(...args);
  expect(res.ok(), `${args[1]} ${args[2]}: ${await res.text()}`).toBeTruthy();
  return (await res.json()) as T;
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

const xss = (p: Page) => p.evaluate(() => (window as unknown as { __xss?: number }).__xss);

test.describe.serial("Sprint 12 — retention, legal hold and disposal", () => {
  let ana: Page;
  let bob: Page;
  let lead: Page;
  let client: Page;
  let outsider: Page;
  let providerId = "";
  let clientId = "";
  let listUrl = "";
  const audits: { id: string; reference: string; request: string; file: string }[] = [];

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    const api = await request.newContext({ baseURL: `${API_URL}/api/v1/`, extraHTTPHeaders: { Origin: WEB_URL } });
    const session = await (await api.post("auth/login", { data: { email: RETENTION_ADMIN_EMAIL, password: E2E_PASSWORD } })).json();
    expect(session.status).toBe("mfa_enrollment_required");
    const start = await (await api.post("auth/mfa/enroll/start", { headers: { "X-CSRF-Token": session.csrf_token } })).json();
    await api.post("auth/mfa/enroll/confirm", { headers: { "X-CSRF-Token": session.csrf_token }, data: { code: totp(start.secret) } });
    const csrf = (await api.storageState()).cookies.find((c) => c.name === "ca_csrf")?.value ?? session.csrf_token;
    const post = async (path: string, data: unknown) => {
      const res = await api.post(path, { headers: { "X-CSRF-Token": csrf }, data });
      expect(res.status(), await res.text()).toBe(201);
      return res.json();
    };
    const provider = await post("organizations", { name: `E2E Firma R ${RUN}`, slug: `e2e-rfirm-${RUN}`, kind: "provider" });
    const clientOrg = await post("organizations", { name: `E2E Păstrare SA ${RUN}`, slug: `e2e-rclient-${RUN}`, kind: "client" });
    const other = await post("organizations", { name: `E2E Altă firmă R ${RUN}`, slug: `e2e-rother-${RUN}`, kind: "provider" });
    [providerId, clientId] = [provider.id, clientOrg.id];
    for (const [org, u, role] of [
      [provider, ANA, "org_admin"],
      [provider, BOB, "org_admin"],
      [provider, LEAD, "lead_auditor"],
      [clientOrg, CLIENT, "client_admin"],
      [other, OUTSIDER, "org_admin"],
    ] as const) {
      await post(`organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await post(`organizations/${provider.id}/clients`, { client_organization_id: clientOrg.id });
    await api.dispose();

    ana = await signIn(browser, ANA.email);
    bob = await signIn(browser, BOB.email);
    lead = await signIn(browser, LEAD.email);
    client = await signIn(browser, CLIENT.email);
    outsider = await signIn(browser, OUTSIDER.email);

    const leadId = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user.id;
    for (const name of ["plan-a.pdf", "plan-b.pdf"]) {
      const audit = await call<{ id: string; reference: string }>(lead, "POST", "audits", {
        provider_organization_id: providerId,
        client_organization_id: clientId,
        title: `Audit păstrare ${name} ${RUN}`,
        lead_auditor_id: leadId,
        start_date: isoDate(),
        end_date: isoDate(30),
      });
      const req = await call<{ id: string }>(lead, "POST", `audits/${audit.id}/requests`, { kind: "document", title: "Planul de continuitate", due_date: isoDate(10) });
      const file = await call<{ id: string }>(client, "POST", `audits/${audit.id}/requests/${req.id}/files`, undefined, { file: { name, mimeType: "application/pdf", buffer: PDF } });
      await call(lead, "POST", `audits/${audit.id}/transitions`, { to_status: "CANCELLED", reason: "Proiect închis." });
      backdate(audit.id);
      audits.push({ id: audit.id, reference: audit.reference, request: req.id, file: file.id });
    }
  });

  test.afterAll(async () => {
    for (const p of [ana, bob, lead, client, outsider]) await p?.context().close();
  });

  const page = () => `/ro/app/retention?org=${providerId}`;
  const download = (p: Page, i: number) => p.request.get(`/api/v1/audits/${audits[i].id}/requests/${audits[i].request}/files/${audits[i].file}/download`);

  test("a policy counts only after a second administrator approves it", async () => {
    await ana.goto("/ro/app/auditor");
    await ana.getByRole("link", { name: "Păstrarea datelor" }).click();
    await expect(ana.getByRole("heading", { name: "Păstrarea datelor", level: 1 })).toBeVisible();
    await expect(ana.getByTestId("no-policy")).toBeVisible();
    await expect(ana.getByTestId("minimum-days")).toContainText("3650");
    await expect(ana.getByTestId("build-list")).toHaveCount(0);
    await ana.getByTestId("policy-new").locator("summary").click();
    const form = ana.getByTestId("policy-create");
    await expect(form.getByLabel("Documente de autorizare *")).toHaveValue("120");
    await form.getByLabel("Fișiere de lucru *").fill("3");
    await form.getByRole("button", { name: "Creează versiunea în lucru" }).click();
    await expect(form.getByRole("alert")).toContainText("între 12 și 360 luni");
    await form.getByLabel("Fișiere de lucru *").fill("48");
    await form.getByRole("button", { name: "Creează versiunea în lucru" }).click();
    await expect(ana.getByTestId("policy-waits")).toBeVisible();
    await expect(ana.getByTestId("policy-approve")).toHaveCount(0);

    await bob.goto(page());
    await bob.getByTestId("policy-approve").getByRole("button").click();
    await expect(bob.getByTestId("policy-in-force")).toContainText("4 ani");
    await expect(bob.getByTestId("due-operation_file")).toHaveText("2");
  });

  test("a hold keeps one file of an approved list; the other is deleted", async () => {
    await ana.goto(page());
    await ana.getByTestId("build-list").click();
    await expect(ana).toHaveURL(/\/retention\/lists\/[0-9a-f-]{36}\?org=/);
    listUrl = ana.url();
    const items = ana.getByTestId("list-item");
    await expect(items).toHaveCount(2);
    await expect(ana.getByTestId("list-status")).toHaveText("De verificat");

    // Exclude a file and put it back.
    const first = items.filter({ hasText: "plan-a.pdf" });
    await first.getByRole("checkbox").check();
    await ana.getByLabel(/Motivul excluderii/).fill("Mai verificăm");
    await ana.getByTestId("exclude").click();
    await expect(first.getByTestId("item-status")).toHaveText("Exclus");
    await first.getByRole("checkbox").check();
    await ana.getByTestId("include").click();
    await expect(first.getByTestId("item-status")).toHaveText("De șters");

    // The hold, with a hostile reason, on the second audit.
    await ana.goto(page());
    await ana.getByTestId("hold-new").locator("summary").click();
    const hold = ana.getByTestId("hold-form");
    await hold.getByLabel("Audit sau client *").selectOption(`audit:${audits[1].id}`);
    await hold.getByLabel("Număr de dosar").fill("12/2026");
    await hold.getByLabel("Motiv *").fill(REASON);
    await hold.getByRole("button", { name: "Blochează ștergerea" }).click();
    await expect(ana.getByTestId("hold-row")).toContainText(REASON);
    expect(await xss(ana)).toBeUndefined();

    await ana.goto(listUrl);
    await expect(items.filter({ hasText: "plan-b.pdf" }).getByTestId("item-held")).toBeVisible();
    await ana.getByTestId("submit-list").getByRole("button").click();
    await expect(ana.getByTestId("list-waits")).toBeVisible();
    await expect(ana.getByTestId("approve-list")).toHaveCount(0);
    expect((await download(client, 0)).status()).toBe(200);

    await bob.goto(listUrl);
    await bob.getByTestId("approve-list").getByRole("button").click();
    await expect(bob.getByTestId("list-status")).toHaveText("Executată");
    const result = bob.getByTestId("list-item");
    await expect(result.filter({ hasText: "plan-a.pdf" }).getByTestId("item-status")).toHaveText("Șters");
    await expect(result.filter({ hasText: "plan-b.pdf" }).getByTestId("item-status")).toHaveText("Păstrat");
    await expect(result.filter({ hasText: "plan-b.pdf" }).getByTestId("item-error")).toContainText("blocată");
    expect((await download(client, 0)).status()).toBe(410);
    expect((await download(client, 1)).status()).toBe(200);

    const [record] = await Promise.all([bob.waitForEvent("download"), bob.getByTestId("record").click()]);
    expect(record.suggestedFilename()).toBe("DSP-001.html");
    const html = readFileSync((await record.path())!, "utf8");
    expect(html).toContain("plan-a.pdf");
    expect(html).toContain("Fișiere șterse: 1 din 2");
  });

  test("the client sees what was deleted and that a hold exists, not why", async () => {
    await client.goto(`/ro/app/audits/${audits[0].id}/operations?tab=requests`);
    await expect(client.getByTestId("disposed").first()).toContainText("Conținut șters la");
    await expect(client.getByText("plan-a.pdf").first()).toBeVisible();
    await expect(client.getByTestId("legal-hold")).toHaveCount(0);
    await client.goto(`/ro/app/audits/${audits[1].id}`);
    await expect(client.getByTestId("legal-hold")).toContainText("HLD-001");

    await client.goto("/ro/app/client");
    await client.getByRole("link", { name: "Păstrarea datelor" }).click();
    await expect(client.getByTestId("client-policies")).toContainText("4 ani");
    await expect(client.getByTestId("client-hold")).toContainText(audits[1].reference);
    await expect(client.getByTestId("client-upcoming")).toContainText("plan-b.pdf");
    await expect(client.getByTestId("client-disposals")).toContainText("DSP-001");
    await expect(client.locator("main")).not.toContainText("Litigiu");
    const list = listUrl.match(/lists\/([0-9a-f-]{36})/)![1];
    const record = await client.request.get(`/api/v1/organizations/${clientId}/retention/client/lists/${list}/record?locale=ro`);
    expect(record.status()).toBe(200);
    const html = await record.text();
    expect(html).toContain("plan-a.pdf");
    expect(html).not.toContain("plan-b.pdf");
    expect(html).not.toContain(BOB.name);
  });

  test("lifting a hold takes a second administrator", async () => {
    await ana.goto(page());
    const ask = ana.getByTestId("release-request");
    await ask.getByLabel("De ce poate fi ridicată *").fill("Litigiul s-a încheiat.");
    await ask.getByRole("button", { name: "Cere ridicarea" }).click();
    await expect(ana.getByTestId("release-waits")).toBeVisible();
    await expect(ana.getByTestId("release")).toHaveCount(0);
    await bob.goto("/ro/app/operations");
    await expect(bob.getByText("Decizii de păstrare de aprobat")).toBeVisible();
    await bob.goto(page());
    await bob.getByTestId("release").getByRole("button").click();
    await expect(bob.getByTestId("holds")).toContainText("Nicio blocare activă.");
    await expect(bob.getByTestId("due-operation_file")).toHaveText("1");
    await client.goto(`/ro/app/audits/${audits[1].id}`);
    await expect(client.getByTestId("audit-reference")).toBeVisible();
    await expect(client.getByTestId("legal-hold")).toHaveCount(0);
  });

  test("other roles and tenants have no access", async () => {
    const list = listUrl.match(/lists\/([0-9a-f-]{36})/)![1];
    await lead.goto(page());
    await expect(lead.getByText("Pagina este destinată administratorilor", { exact: false })).toBeVisible();
    await expect(lead.getByRole("link", { name: "Păstrarea datelor" })).toHaveCount(0);
    expect((await send(lead, "GET", `organizations/${providerId}/retention`)).status()).toBe(403);
    expect((await send(client, "GET", `organizations/${providerId}/retention/lists/${list}`)).status()).toBe(404);
    // The outsider administers another provider: the list does not exist there.
    await outsider.goto(listUrl);
    await expect(outsider.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    for (const path of ["", `/lists/${list}`, "/client"]) expect((await send(outsider, "GET", `organizations/${providerId}/retention${path}`)).status()).toBe(404);
    expect((await send(outsider, "POST", `organizations/${providerId}/retention/lists/${list}/approve`, { version: 1 })).status()).toBe(404);
    await outsider.goto("/en/app/retention");
    await expect(outsider.getByTestId("single-admin")).toBeVisible();
  });

  test("an administrator registers the certificate of a signer, never their own", async () => {
    await ana.goto("/ro/app");
    await ana.getByRole("link", { name: "Semnarea rapoartelor" }).first().click();
    await expect(ana.getByRole("heading", { name: "Semnarea rapoartelor", level: 1 })).toBeVisible();
    const form = ana.getByTestId("register-certificate");
    const person = form.getByLabel("Persoana");
    await expect(person.locator("option", { hasText: ANA.email })).toHaveCount(0);
    await person.selectOption({ label: `${LEAD.name} (${LEAD.email})` });
    await form.getByLabel("Numărul din certificat").fill("PNORO-1900101000042");
    await form.getByRole("button", { name: "Înregistrează certificatul" }).click();
    const profiles = ana.getByTestId("signer-profiles");
    await expect(profiles).toContainText(LEAD.name);
    await expect(profiles).toContainText("0042");
    await expect(profiles).not.toContainText("1900101000042");
    const rule = ana.getByTestId("signing-rule");
    await rule.getByLabel("Cine semnează").selectOption("NOT_APPROVER");
    await rule.getByRole("button", { name: "Salvează regula" }).click();
    await expect.poll(async () => (await call<{ signer_rule: string }>(ana, "GET", `organizations/${providerId}/signing/policy`)).signer_rule).toBe("NOT_APPROVER");

    await lead.goto("/ro/app/signing");
    await expect(lead.getByText("Setările de semnare sunt pentru administratorii", { exact: false })).toBeVisible();
    await expect(lead.getByRole("link", { name: "Semnarea rapoartelor" })).toHaveCount(0);
    expect((await send(outsider, "GET", `organizations/${providerId}/signing/profiles`)).status()).toBe(404);
  });

  test("the pages of this module are accessible, in both languages", async () => {
    test.setTimeout(300_000);
    await crawlAccessible(ana, { only: /retention|members|ownership|sso|signing/, atLeast: 5 });
    await crawlAccessible(client, { only: /retention/, atLeast: 1 });
  });
});
