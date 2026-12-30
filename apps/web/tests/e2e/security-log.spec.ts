import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { expect, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible, expectAccessible } from "./a11y";
import { E2E_PASSWORD, LOG_ADMIN_EMAIL, WEB_URL } from "./constants";
import { authenticatorCode, completeMfa } from "./mfa";

/**
 * Sprint 20 — the security log, through the UI, against the real stack (synthetic data).
 *
 * An audit firm downloads a file of its client. The client's administrator finds it in the
 * log, searches by person and result, and takes the period as a chained file, which is
 * checked as docs/SECURITY_LOG.md describes. Other roles are refused.
 */

const RUN = `l${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: `Lia Lead ${RUN}` };
const CLARA = { email: `clara.${RUN}@client-e2e.example.com`, name: "Clara Client" };
const ULA = { email: `ula.${RUN}@client-e2e.example.com`, name: "Ula User" };
const NEW = { email: `nora.${RUN}@client-e2e.example.com`, name: "Nora Nouă" };
const FIRM = `E2E Firma L ${RUN}`;
const DOWNLOADED = "Descărcarea unui fișier dintr-o solicitare";
const INTERNAL = "Sarcina internă a echipei";
const isoDate = (offsetDays = 0) => new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);

async function send(page: Page, method: string, path: string, data?: unknown, multipart?: Record<string, unknown>) {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  return page.request.fetch(`/api/v1/${path}`, { method, headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, ...(data !== undefined ? { data } : {}), ...(multipart ? { multipart: multipart as never } : {}) });
}

async function call<T = { id: string }>(...args: Parameters<typeof send>): Promise<T> {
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

test.describe.serial("Sprint 20 — the security log", () => {
  let admin: Page;
  let lead: Page;
  let clara: Page;
  let ula: Page;
  let providerId = "";
  let clientId = "";
  let auditId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    admin = await signIn(browser, LOG_ADMIN_EMAIL);
    providerId = (await call(admin, "POST", "organizations", { name: FIRM, slug: `e2e-lfirm-${RUN}`, kind: "provider" })).id;
    clientId = (await call(admin, "POST", "organizations", { name: `E2E Jurnal SRL ${RUN}`, slug: `e2e-lclient-${RUN}`, kind: "client" })).id;
    for (const [org, u, role] of [
      [providerId, LEAD, "lead_auditor"],
      [clientId, CLARA, "client_admin"],
      [clientId, ULA, "client_user"],
    ] as const) {
      await call(admin, "POST", `organizations/${org}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await call(admin, "POST", `organizations/${providerId}/clients`, { client_organization_id: clientId });
    lead = await signIn(browser, LEAD.email);
    clara = await signIn(browser, CLARA.email);
    ula = await signIn(browser, ULA.email);
    const me = async (p: Page) => (await call<{ user: { id: string } }>(p, "GET", "auth/session")).user.id;
    auditId = (await call(lead, "POST", "audits", { provider_organization_id: providerId, client_organization_id: clientId, title: `Audit cu jurnal ${RUN}`, lead_auditor_id: await me(lead), start_date: isoDate(), end_date: isoDate(30) })).id;
    const request = await call(lead, "POST", `audits/${auditId}/requests`, { kind: "document", title: "Politica de parole", due_date: isoDate(10), assignee_user_id: await me(ula) });
    const file = await call(ula, "POST", `audits/${auditId}/requests/${request.id}/files`, undefined, { file: { name: "politica.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.4\n%%EOF\n") }, description: "Politica" });
    expect((await send(lead, "GET", `audits/${auditId}/requests/${request.id}/files/${file.id}/download`)).status()).toBe(200);
    await call(lead, "POST", `audits/${auditId}/tasks`, { title: INTERNAL });
    await call(clara, "POST", `organizations/${clientId}/assets`, { name: "Server jurnal", asset_type: "server", environment: "production", criticality: "high" });
  });

  test.afterAll(async () => {
    for (const p of [admin, lead, clara, ula]) await p?.context().close();
  });

  test("the client finds what the firm took, in plain words", async () => {
    await clara.goto("/ro/app/client");
    await expect(clara.getByTestId("recent-events")).toContainText("Adăugarea unui activ");
    await clara.getByRole("link", { name: "Tot jurnalul" }).click();
    await expect(clara.getByRole("heading", { name: "Jurnal de securitate", level: 1 })).toBeVisible();
    await expect(clara.getByTestId("log-complete-since")).toContainText("este completă începând cu");
    const taken = clara.getByTestId("security-log").locator("tr[data-action='request.download']");
    await expect(taken).toHaveCount(1);
    await expect(taken).toContainText(DOWNLOADED);
    await expect(taken).toContainText(LEAD.name);
    await expect(taken).toContainText(FIRM);
    // Who from outside: a name and a firm, never an address.
    await expect(taken).not.toContainText(LEAD.email);
    await expect(taken).not.toContainText("127.0.0.1");
    // The firm's own work is not here; the platform's administrator is, without a name.
    await expect(clara.locator("tr[data-action^='task.']")).toHaveCount(0);
    await expect(clara.getByTestId("security-log")).not.toContainText(INTERNAL);
    const linked = clara.locator("tr[data-action='organization.client_link']");
    await expect(linked).toContainText("Administrator al platformei");
    await expect(clara.getByTestId("security-log")).not.toContainText("E2E Log Admin");
    await expectAccessible(clara);

    await clara.getByRole("link", { name: "Server jurnal" }).click();
    await expect(clara.getByRole("heading", { name: /Server jurnal/ })).toBeVisible();
  });

  test("it is searched by person, result, kind and audit", async () => {
    await clara.goto(`/ro/app/security-log?org=${clientId}`);
    const rows = clara.getByTestId("security-log").locator("tbody tr");
    const search = clara.getByRole("search");
    await search.getByLabel("Persoană").selectOption({ label: `${LEAD.name} (${FIRM})` });
    await search.getByRole("button", { name: "Arată evenimentele" }).click();
    await expect(clara).toHaveURL(/person=/);
    await expect(search.getByLabel("Persoană")).toHaveValue(/.+/);
    await expect(rows.first()).toBeVisible();
    for (const row of await rows.all()) await expect(row).toContainText(LEAD.name);
    await search.getByLabel("Fel").selectOption("files");
    await search.getByRole("button", { name: "Arată evenimentele" }).click();
    await expect(clara).toHaveURL(/category=files/);
    await expect(rows).toHaveCount(1);
    await clara.getByRole("link", { name: "Șterge filtrele" }).click();
    await search.getByLabel("De la data").fill(isoDate(-3));
    await search.getByLabel("Până la data (inclusiv)").fill(isoDate(-2));
    await search.getByRole("button", { name: "Arată evenimentele" }).click();
    await expect(clara.getByText("Niciun eveniment nu corespunde căutării.")).toBeVisible();
    // A sense made of nothing is not an error page.
    await clara.goto(`/ro/app/security-log?org=${clientId}&from=ieri&person=x&before=-1&outcome=denied`);
    await expect(search.getByLabel("Rezultat")).toHaveValue("denied");
  });

  test("the period is taken as a file whose lines are chained", async () => {
    test.setTimeout(120_000);
    await clara.goto(`/ro/app/security-log?org=${clientId}`);
    const card = clara.getByTestId("log-file");
    await card.getByRole("button", { name: "Pregătește un fișier" }).click();
    await card.getByLabel("Format").selectOption("jsonl");
    await expectAccessible(clara);
    await card.getByLabel("Parola contului").fill(E2E_PASSWORD);
    await card.getByLabel("Cod din aplicația de autentificare").fill(await authenticatorCode(clara, CLARA.email));
    const [file] = await Promise.all([clara.waitForEvent("download", { timeout: 60_000 }), card.getByRole("button", { name: "Descarcă jurnalul" }).click()]);
    expect(file.suggestedFilename()).toMatch(new RegExp(`^security-log-e2e-lclient-${RUN}-.*\\.jsonl$`));
    const path = (await file.path())!;
    const text = readFileSync(path, "utf8");
    const lines = text.trim().split("\n").map((l) => JSON.parse(l) as { event: { action: string; what: string } });
    expect(lines.filter((l) => l.event.action === "request.download").map((l) => l.event.what)).toEqual([DOWNLOADED]);
    expect(text).not.toContain(LEAD.email);
    expect(text).not.toContain(INTERNAL);
    const check = `
import hashlib, json, sys
prev = "0" * 64
for line in open(sys.argv[1], encoding="utf-8"):
    row = json.loads(line); told = row.pop("hash")
    assert row["prev"] == prev
    prev = hashlib.sha256(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    assert prev == told
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())`;
    const sum = execFileSync("python3", ["-I", "-c", check, path], { encoding: "utf8" }).trim();
    await expect(card.getByRole("status")).toContainText(sum);
    await expect(card.getByRole("status")).toContainText(new RegExp(`${lines.length} (de )?evenimente`));
    // Taking it is itself in the log.
    await clara.reload();
    await expect(clara.locator("tr[data-action='security_log.file']").first()).toContainText(CLARA.name);
  });

  test("administrators are told of a new administrator", async () => {
    await call(admin, "POST", `organizations/${clientId}/members`, { email: NEW.email, full_name: NEW.name, role: "client_admin", initial_password: E2E_PASSWORD });
    await clara.goto("/ro/app/notifications");
    const notice = clara.getByRole("listitem").filter({ hasText: NEW.name }).first();
    await expect(notice).toBeVisible();
    await expect(notice).toContainText("administrator");
  });

  test("other roles have no log, and the firm sees its own", async () => {
    await ula.goto("/ro/app/client");
    await expect(ula.getByRole("link", { name: "Jurnal de securitate" })).toHaveCount(0);
    await ula.goto(`/ro/app/security-log?org=${clientId}`);
    await expect(ula.getByText("Rolul dumneavoastră nu include acces la jurnalul de securitate.")).toBeVisible();
    expect((await send(ula, "GET", `organizations/${clientId}/audit-events`)).status()).toBe(403);
    expect((await send(lead, "GET", `organizations/${clientId}/audit-events`)).status()).toBe(404);
    expect((await send(ula, "POST", `organizations/${clientId}/audit-events/file`, { password: E2E_PASSWORD, code: "000000", format: "csv", since: `${isoDate(-1)}T00:00:00Z`, until: `${isoDate(1)}T00:00:00Z` })).status()).toBe(403);
    await lead.goto(`/ro/app/security-log?org=${clientId}`);
    await expect(lead.getByText(FIRM).first()).toBeVisible();
    await expect(lead.locator("tr[data-action^='task.']").first()).toBeVisible();
    // The history on the audit's page uses the same words.
    await lead.goto(`/ro/app/audits/${auditId}`);
    await expect(lead.getByTestId("audit-history")).toContainText(`de ${LEAD.name}`);
  });

  test("a platform administrator sees the administrative part, not the client's audits", async () => {
    await admin.goto("/ro/app/admin?tab=history");
    const search = admin.getByRole("search");
    await search.getByLabel("Organizație").selectOption({ label: `E2E Jurnal SRL ${RUN}` });
    await search.getByRole("button", { name: "Arată evenimentele" }).click();
    await expect(admin).toHaveURL(/tab=history.*organization=/);
    const log = admin.getByTestId("security-log");
    await expect(log).toContainText("Crearea organizației");
    await expect(log).not.toContainText(DOWNLOADED);
    await expect(log).not.toContainText("politica.pdf");
    await expectAccessible(admin);
  });

  test("the pages pass the accessibility rules in both languages", async () => {
    test.setTimeout(180_000);
    await crawlAccessible(clara, { only: /security-log/, atLeast: 2 });
    await crawlAccessible(lead, { only: /security-log/, atLeast: 2 });
    await admin.goto("/en/app/admin?tab=history");
    await expectAccessible(admin);
  });
});
