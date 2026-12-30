import { readFileSync } from "node:fs";
import { expect, test, type Browser, type Locator, type Page } from "@playwright/test";
import { expectAccessible } from "./a11y";
import { ACCOUNT_ADMIN2_EMAIL, ACCOUNT_ADMIN_EMAIL, E2E_PASSWORD, MAILBOX, WEB_URL } from "./constants";
import { authenticatorCode, completeMfa, sameAuthenticator } from "./mfa";

/**
 * Sprint 21 — a person's own account and platform administrators, through the UI, against
 * the real stack (synthetic data). The links are opened from the messages the platform sends.
 */

const RUN = `a${Date.now().toString(36)}`;
const ANA = { email: `ana.${RUN}@client-e2e.example.com`, name: `Ana Cont ${RUN}` };
const ANA_NEW = `ana.noua.${RUN}@client-e2e.example.com`;
const BOSS = { email: `sef.${RUN}@client-e2e.example.com`, name: "Sef Client" };
const NEWCOMER = { email: `mara.${RUN}@e2e.example.com`, name: `Mara Admin ${RUN}` };

async function call<T = Record<string, unknown>>(page: Page, method: string, path: string, data?: unknown): Promise<T> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, { method, headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, ...(data !== undefined ? { data } : {}) });
  expect(res.ok(), `${method} ${path}: ${await res.text()}`).toBeTruthy();
  return (await res.json()) as T;
}

async function fillLogin(page: Page, email: string) {
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
}

async function signIn(browser: Browser, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await fillLogin(page, email);
  await completeMfa(page, email);
  return page;
}

type Mail = { to: string; subject: string; body: string };
const mails = (to: string): Mail[] =>
  readFileSync(MAILBOX, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Mail)
    .filter((m) => m.to === to);

/** The newest link of that page in the messages sent to an address. */
async function linkFor(to: string, page: string): Promise<string> {
  const find = () => mails(to).reverse().map((m) => m.body.match(/https?:\/\/\S+#token=\S+/)?.[0]).find((l) => l?.includes(`/${page}#`));
  await expect.poll(find, { timeout: 20_000 }).toBeTruthy();
  return find()!;
}

async function confirm(form: Locator, page: Page, email: string, button: string, reason?: string) {
  if (reason !== undefined) await form.getByLabel("Motivul", { exact: true }).fill(reason);
  await form.getByLabel("Parola contului").fill(E2E_PASSWORD);
  await form.getByLabel("Cod din aplicația de autentificare").fill(await authenticatorCode(page, email));
  await form.getByRole("button", { name: button, exact: true }).click();
}

test.describe.serial("Sprint 21 — own account", () => {
  let first: Page;
  let second: Page;
  let boss: Page;
  let ana: Page;
  let clientId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    first = await signIn(browser, ACCOUNT_ADMIN_EMAIL);
    second = await signIn(browser, ACCOUNT_ADMIN2_EMAIL);
    clientId = (await call<{ id: string }>(first, "POST", "organizations", { name: `E2E Cont SRL ${RUN}`, slug: `e2e-account-${RUN}`, kind: "client" })).id;
    for (const [u, role] of [
      [BOSS, "client_admin"],
      [ANA, "client_user"],
    ] as const) {
      await call(first, "POST", `organizations/${clientId}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    boss = await signIn(browser, BOSS.email);
    ana = await signIn(browser, ANA.email);
  });

  test.afterAll(async () => {
    for (const p of [first, second, boss, ana]) await p?.context().close();
  });

  async function askFor(address: string) {
    await ana.goto("/ro/app/settings");
    const section = ana.getByTestId("email-change");
    await section.getByRole("button", { name: /^(Schimbă adresa|Folosește altă adresă)…$/ }).click();
    await section.getByLabel("Adresa nouă").fill(address);
    await confirm(section, ana, ANA.email, "Trimite linkul");
    await expect(ana.getByTestId("email-change-waiting")).toContainText(address);
  }

  test("the old address stops a change", async ({ browser }) => {
    test.setTimeout(120_000);
    await askFor(`gresit.${RUN}@client-e2e.example.com`);
    await expectAccessible(ana);
    const page = await (await browser.newContext()).newPage();
    await page.goto(await linkFor(ANA.email, "stop-email-change"));
    await expect(page).toHaveURL(/\/ro\/stop-email-change$/); // the token left the address bar
    await expectAccessible(page);
    await page.getByRole("button", { name: "Oprește schimbarea" }).click();
    await expect(page.getByTestId("email-link-done")).toContainText("Schimbarea a fost oprită");
    // The other link is dead, and whoever asked is signed out.
    await page.goto(await linkFor(`gresit.${RUN}@client-e2e.example.com`, "confirm-email"));
    await page.getByRole("button", { name: "Confirmă adresa" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "link" })).toBeVisible();
    await page.context().close();
    await ana.goto("/ro/app/settings");
    await expect(ana).toHaveURL(/\/login/);
    await fillLogin(ana, ANA.email);
    await completeMfa(ana, ANA.email);
  });

  test("the address changes from the new mailbox, and the administrators are told", async ({ browser }) => {
    test.setTimeout(150_000);
    await askFor(ANA_NEW);
    const page = await (await browser.newContext()).newPage();
    const link = await linkFor(ANA_NEW, "confirm-email");
    await page.goto(link);
    await expect(page.getByRole("heading", { level: 1, name: "Confirmați noua adresă" })).toBeVisible();
    await expectAccessible(page);
    await page.getByRole("button", { name: "Confirmă adresa" }).click();
    await expect(page.getByTestId("email-link-done")).toContainText(ANA_NEW);
    await page.context().close();
    await expect.poll(() => mails(ANA.email).some((m) => m.body.includes(`a devenit ${ANA_NEW}`))).toBe(true);
    sameAuthenticator(ANA.email, ANA_NEW);
    await fillLogin(ana, ANA_NEW);
    await completeMfa(ana, ANA_NEW);
    await ana.goto("/ro/app/settings");
    await expect(ana.getByTestId("email-change")).toContainText(ANA_NEW);
    await expect(ana.getByTestId("own-events").locator("[data-action='user.email_change']")).toBeVisible();
    await boss.goto("/ro/app/notifications");
    await expect(boss.getByTestId("notification-list")).toContainText(`${ANA.name} are o altă adresă de e-mail`);
    expect(mails(BOSS.email).some((m) => m.body.includes(ANA_NEW))).toBe(false);
  });

  test("new recovery codes, and one used to sign in", async () => {
    test.setTimeout(150_000);
    await ana.goto("/ro/app/settings");
    const card = ana.locator("#recovery-codes");
    await expect(card.getByTestId("codes-left")).toContainText("10 coduri rămase");
    await card.getByRole("button", { name: "Creează coduri noi…" }).click();
    await confirm(card, ana, ANA_NEW, "Creează coduri noi");
    const shown = card.getByTestId("recovery-codes").locator("li");
    await expect(shown).toHaveCount(10);
    const codes = await shown.allTextContents();
    await expectAccessible(ana);
    await card.getByRole("button", { name: "Am salvat codurile de recuperare" }).click();
    await expect(card.getByTestId("recovery-codes")).toHaveCount(0);
    await ana.context().clearCookies();
    await fillLogin(ana, ANA_NEW);
    await expect(ana).toHaveURL(/\/mfa$/);
    await ana.getByLabel("Cod de verificare").fill(codes[0]!);
    await ana.getByRole("button", { name: "Verifică" }).click();
    await expect(ana).toHaveURL(/\/app\//);
    await ana.goto("/ro/app/settings");
    await expect(card.getByTestId("codes-left")).toContainText("9 coduri rămase");
    await expect.poll(() => mails(ANA_NEW).filter((m) => m.body.includes("Coduri rămase: 9.")).length).toBe(1);
    await ana.goto("/en/app/settings");
    await expect(ana.getByRole("heading", { name: "Account security" })).toBeVisible();
    await expect(ana.getByTestId("codes-left")).toContainText("9 codes left");
    await expectAccessible(ana);
  });

  test("an administrator is proposed, approved by another, accepts, and gives it up", async ({ browser }) => {
    test.setTimeout(240_000);
    await first.goto("/ro/app/admin");
    await first.getByRole("link", { name: "Administratori", exact: true }).click();
    await expect(first.getByRole("heading", { level: 1, name: "Administratorii platformei" })).toBeVisible();
    await first.getByRole("button", { name: "Propune un administrator…" }).click();
    const form = first.getByTestId("propose");
    await form.getByLabel("Adresă de email").fill(NEWCOMER.email);
    await form.getByLabel("Nume complet").fill(NEWCOMER.name);
    await expectAccessible(first);
    await confirm(form, first, ACCOUNT_ADMIN_EMAIL, "Propune un administrator", "Preia de la un coleg care pleacă");
    const mine = first.getByTestId(`proposal-${NEWCOMER.email}`);
    await expect(mine).toContainText("Alt administrator trebuie să aprobe.");
    await expect(mine.getByRole("button", { name: "Aprobă…" })).toHaveCount(0);

    await second.goto("/en/app/admin/administrators");
    await expectAccessible(second);
    await second.goto("/ro/app/admin/administrators");
    const theirs = second.getByTestId(`proposal-${NEWCOMER.email}`);
    await theirs.getByRole("button", { name: "Aprobă…" }).click();
    await confirm(theirs, second, ACCOUNT_ADMIN2_EMAIL, "Aprobă");
    await expect(theirs).toHaveAttribute("data-state", "approved");

    const mara = await (await browser.newContext()).newPage();
    await mara.goto(await linkFor(NEWCOMER.email, "accept-invitation"));
    await mara.getByLabel("Parolă nouă").fill(E2E_PASSWORD);
    await mara.getByLabel("Confirmați parola").fill(E2E_PASSWORD);
    await mara.getByRole("button", { name: "Setează parola" }).click();
    await expect(mara.getByTestId("password-set")).toBeVisible();
    await fillLogin(mara, NEWCOMER.email);
    await completeMfa(mara, NEWCOMER.email);
    await expect(mara.getByRole("link", { name: "Administrare" })).toHaveCount(0);
    await mara.goto("/ro/app/settings");
    const offer = mara.getByTestId("platform-admin-offer");
    await expectAccessible(mara);
    await offer.getByRole("button", { name: "Acceptă rolul…" }).click();
    await confirm(offer, mara, NEWCOMER.email, "Acceptă rolul");
    await expect(mara.getByRole("heading", { level: 1, name: "Administrarea platformei" })).toBeVisible();

    await first.goto("/ro/app/admin/administrators");
    await expect(first.getByTestId(`admin-${NEWCOMER.email}`)).toContainText("propus de E2E Account Admin, aprobat de E2E Second Account Admin");
    await first.goto("/ro/app/notifications");
    await expect(first.getByTestId("notification-list")).toContainText(`${NEWCOMER.name} este acum administrator al platformei.`);

    await mara.goto("/ro/app/admin/administrators");
    const self = mara.getByTestId(`admin-${NEWCOMER.email}`);
    await self.getByRole("button", { name: "Renunță la rol…" }).click();
    await confirm(self, mara, NEWCOMER.email, "Renunță la rol", "Rolul a fost doar pentru o probă");
    await expect(mara).toHaveURL(/\/login/);
    await second.goto("/ro/app/admin/administrators");
    await expect(second.getByTestId(`admin-${NEWCOMER.email}`)).toHaveCount(0);
    await expect(second.getByTestId("past-admins")).toContainText(NEWCOMER.name);
    await mara.context().close();
  });
});
