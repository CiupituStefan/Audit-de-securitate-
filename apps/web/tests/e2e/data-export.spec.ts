import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, test, type Browser, type Page } from "@playwright/test";
import { crawlAccessible, expectAccessible } from "./a11y";
import { E2E_PASSWORD, EXPORT_ADMIN_EMAIL, WEB_URL } from "./constants";
import { authenticatorCode, completeMfa } from "./mfa";

/**
 * Sprint 18 — a client's copy of its data and the end of a relationship, through the UI,
 * against the real stack (synthetic data).
 *
 * The client's administrator proves who they are again, asks for the copy and downloads
 * it; the archive is checked with its own list of sums and opened as a page, without a
 * network. A second administrator is told and deletes it. Nobody else gets anything. The
 * platform administrator announces the end, follows the checklist and deactivates.
 */

const RUN = `x${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Lia Lead" };
const CLARA = { email: `clara.${RUN}@client-e2e.example.com`, name: "Clara Client" };
const DAN = { email: `dan.${RUN}@client-e2e.example.com`, name: "Dan Client" };
const USER = { email: `user.${RUN}@client-e2e.example.com`, name: "Ula Utilizator" };
const PDF = Buffer.from("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
const HOSTILE = `<img src=x onerror="window.__xss=1"> =1+1 ${RUN}`;

const isoDate = (offsetDays = 0) => new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);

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

test.describe.serial("Sprint 18 — our data and the end of a relationship", () => {
  let admin: Page;
  let lead: Page;
  let clara: Page;
  let dan: Page;
  let user: Page;
  let clientId = "";
  let exportId = "";
  const dir = mkdtempSync(join(tmpdir(), "cyberaudit-e2e-export-"));

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    admin = await signIn(browser, EXPORT_ADMIN_EMAIL);
    const provider = await call<{ id: string }>(admin, "POST", "organizations", { name: `E2E Firma X ${RUN}`, slug: `e2e-xfirm-${RUN}`, kind: "provider" });
    const clientOrg = await call<{ id: string }>(admin, "POST", "organizations", { name: `E2E Exportată SA ${RUN}`, slug: `e2e-xclient-${RUN}`, kind: "client" });
    clientId = clientOrg.id;
    for (const [org, u, role] of [
      [provider, LEAD, "lead_auditor"],
      [clientOrg, CLARA, "client_admin"],
      [clientOrg, DAN, "client_admin"],
      [clientOrg, USER, "client_user"],
    ] as const) {
      await call(admin, "POST", `organizations/${org.id}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await call(admin, "POST", `organizations/${provider.id}/clients`, { client_organization_id: clientId });
    lead = await signIn(browser, LEAD.email);
    clara = await signIn(browser, CLARA.email);
    dan = await signIn(browser, DAN.email);
    user = await signIn(browser, USER.email);
    const leadId = (await call<{ user: { id: string } }>(lead, "GET", "auth/session")).user.id;
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientId,
      title: `Audit de exportat ${RUN}`,
      lead_auditor_id: leadId,
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    const req = await call<{ id: string }>(lead, "POST", `audits/${audit.id}/requests`, { kind: "document", title: HOSTILE, due_date: isoDate(10) });
    await call(clara, "POST", `audits/${audit.id}/requests/${req.id}/files`, undefined, { file: { name: "plan de răspuns.pdf", mimeType: "application/pdf", buffer: PDF } });
  });

  test.afterAll(async () => {
    for (const p of [admin, lead, clara, dan, user]) await p?.context().close();
    rmSync(dir, { recursive: true, force: true });
  });

  async function ask(p: Page, email: string, password = E2E_PASSWORD) {
    const form = p.getByTestId("export-ask");
    await form.getByLabel("Parola contului").fill(password);
    await form.getByLabel("Cod din aplicația de autentificare").fill(await authenticatorCode(p, email));
    await form.getByRole("button", { name: "Cere copia" }).click();
  }

  test("asking needs the password and a code; the archive is whole and opens offline", async ({ browser }) => {
    test.setTimeout(180_000);
    await clara.goto("/ro/app/client");
    await clara.getByRole("link", { name: "Datele noastre" }).click();
    await expect(clara.getByRole("heading", { name: "Datele noastre", level: 1 })).toBeVisible();
    await ask(clara, CLARA.email, "gresita-Parola-1!");
    await expect(clara.getByTestId("export-ask").getByRole("alert")).toBeVisible();
    await expect(clara.getByLabel("Parola contului")).toHaveValue("");
    await expect(clara.getByTestId("export-ready")).toHaveCount(0);

    await ask(clara, CLARA.email);
    const ready = clara.getByTestId("export-ready");
    await expect(ready).toBeVisible({ timeout: 60_000 });
    await expect(ready).toContainText("Niciun fișier nu lipsește.");
    const [file] = await Promise.all([clara.waitForEvent("download"), ready.getByTestId("export-part").click()]);
    expect(file.suggestedFilename()).toMatch(new RegExp(`^e2e-xclient-${RUN}-\\d{4}-\\d{2}-\\d{2}-1\\.zip$`));
    const archive = (await file.path())!;
    await expect(ready).toContainText(createHash("sha256").update(readFileSync(archive)).digest("hex"));

    // As the page of the archive says: unpack, check the sums, open index.html.
    execFileSync("python3", ["-I", "-m", "zipfile", "-e", archive, dir]);
    const checked = execFileSync("sha256sum", ["-c", "SHA256SUMS"], { cwd: dir, encoding: "utf8" });
    expect(checked.trim().split("\n").every((line) => line.endsWith(": OK"))).toBe(true);
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { files: { name: string; path: string; status: string }[] };
    const plan = manifest.files.find((f) => f.name === "plan de răspuns.pdf")!;
    expect(plan.status).toBe("included");
    expect(readFileSync(join(dir, plan.path)).equals(PDF)).toBe(true);
    for (const name of ["manifest.json", "data/members.json", "tables/members.csv", "data/requests.json"]) {
      expect(readFileSync(join(dir, name), "utf8")).not.toMatch(/password_hash|mfa_secret|storage_key/);
    }

    const context = await browser.newContext({ offline: true });
    const page = await context.newPage();
    await page.goto(pathToFileURL(join(dir, "index.html")).href);
    await expect(page.getByRole("heading", { level: 1 })).toContainText("E2E Exportată SA");
    await expectAccessible(page);
    await page.locator('a[href="pages/requests.html"]').first().click();
    await expect(page.getByText(HOSTILE).first()).toBeVisible();
    expect(await xss(page)).toBeUndefined();
    await expectAccessible(page);
    await context.close();
  });

  test("the other administrator is told, sees who downloaded, and deletes the copy", async () => {
    await dan.goto("/ro/app/notifications");
    await expect(dan.getByText(`${CLARA.name} a cerut o copie`, { exact: false })).toBeVisible();
    await dan.locator(`a[href$="/app/data-export?org=${clientId}"]`).first().click();
    const ready = dan.getByTestId("export-ready");
    await ready.getByText("Pașii acestei copii").click();
    await expect(ready).toContainText(`Descărcată, partea 1 · ${CLARA.name}`);
    const data = await call<{ exports: { id: string }[] }>(dan, "GET", `organizations/${clientId}/data-export`);
    exportId = data.exports[0].id;

    // Nobody else: not the firm, not another role, not the platform's administrator.
    const paths = [`organizations/${clientId}/data-export`, `organizations/${clientId}/data-export/${exportId}/parts/1`];
    for (const path of paths) {
      expect((await send(user, "GET", path)).status()).toBe(403);
      expect((await send(admin, "GET", path)).status()).toBe(403);
      expect((await send(lead, "GET", path)).status()).toBe(404);
    }
    for (const p of [user, lead]) {
      await p.goto(`/ro/app/data-export?org=${clientId}`);
      await expect(p.getByText("Numai administratorii unei organizații client", { exact: false })).toBeVisible();
      await expect(p.getByRole("link", { name: "Datele noastre" })).toHaveCount(0);
    }

    await ready.getByRole("button", { name: "Șterge copia acum" }).click();
    await expect(ready).toContainText("se șterge definitiv și nu mai poate fi descărcată");
    await ready.getByRole("button", { name: "Șterge copia acum" }).click();
    await expect(dan.getByTestId("export-ready")).toHaveCount(0);
    await expect(dan.getByTestId("export-history")).toContainText("Ștearsă");
    expect((await send(clara, "GET", paths[1])).status()).toBe(409);
  });

  test("the end is announced, the checklist follows, the pages are accessible", async () => {
    test.setTimeout(300_000);
    await admin.goto("/ro/app/admin");
    await admin.getByRole("row", { name: new RegExp(`E2E Exportată SA ${RUN}`) }).getByRole("link", { name: "Încheierea relației" }).click();
    const steps = admin.getByTestId("ending-steps");
    await expect(steps.locator('[data-step="announced"]')).toHaveAttribute("data-done", "false");
    // The copy was downloaded in the first test and deleted in the second: still taken.
    await expect(steps.locator('[data-step="export"]')).toHaveAttribute("data-done", "true");
    await expect(steps.locator('[data-step="export"]')).toContainText("Descărcată.");
    await expect(steps.locator('[data-step="audits"]')).toContainText("Un audit deschis.");
    await admin.getByLabel("Accesul se încheie la").fill(isoDate(30));
    await admin.getByRole("button", { name: "Anunță data" }).click();
    await expect(steps.locator('[data-step="announced"]')).toHaveAttribute("data-done", "true");

    await clara.goto("/ro/app/data-export");
    await expect(clara.getByTestId("access-ends")).toBeVisible();
    await ask(clara, CLARA.email);
    await expect(clara.getByTestId("export-ready")).toBeVisible({ timeout: 60_000 });
    await crawlAccessible(clara, { only: /data-export/, atLeast: 1 });
    await admin.reload();
    await expect(steps.locator('[data-step="export"]')).toContainText("nedescărcată");
    for (const lang of ["ro", "en"]) {
      await admin.goto(`/${lang}/app/admin/organizations/${clientId}`);
      await expectAccessible(admin);
    }
    await user.goto(`/ro/app/admin/organizations/${clientId}`);
    await expect(user.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
  });

  test("deactivating shows what is affected first, then ends the access", async () => {
    await admin.goto(`/ro/app/admin/organizations/${clientId}`);
    const last = admin.locator('[data-step="deactivated"]');
    await last.getByRole("button", { name: "Dezactivează" }).click();
    const confirm = last.getByRole("group");
    await expect(confirm).toContainText("Audituri deschise");
    await expect(confirm.locator("dd").first()).toHaveText("1");
    await confirm.getByRole("button", { name: "Anulează" }).click();
    expect((await send(clara, "GET", `organizations/${clientId}/data-export`)).status()).toBe(200);
    await last.getByRole("button", { name: "Dezactivează" }).click();
    await last.getByRole("button", { name: "Dezactivează acum" }).click();
    await expect(last).toHaveAttribute("data-done", "true");
    // The copy goes with the access, and nothing was deleted.
    expect([401, 403, 404]).toContain((await send(clara, "GET", `organizations/${clientId}/data-export`)).status());
    await last.getByRole("button", { name: "Reactivează" }).click();
    await expect(last).toHaveAttribute("data-done", "false");
    expect((await send(clara, "GET", `organizations/${clientId}/data-export`)).status()).toBe(200);
  });
});
