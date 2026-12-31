import { readFileSync } from "node:fs";
import { type CDPSession, expect, test, type Browser, type Locator, type Page } from "@playwright/test";
import { expectAccessible } from "./a11y";
import { E2E_PASSWORD, KEYS_ADMIN_EMAIL, MAILBOX, WEB_PORT, WEB_URL } from "./constants";
import { authenticatorCode, completeMfa } from "./mfa";

/**
 * Sprint 22 — passkeys and security keys, through the UI, against the real stack. The browser
 * is real and checks the address itself; the device that holds the keys is Chromium's virtual
 * one, so nothing here says how a phone, a laptop or a USB key behaves.
 */

const RUN = `k${Date.now().toString(36)}`;
const ANA = { email: `ana.${RUN}@client-e2e.example.com`, name: "Ana Chei" };
const NO_ANSWER = "Cheia nu a răspuns";

async function call<T = Record<string, unknown>>(page: Page, method: string, path: string, data?: unknown): Promise<T> {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  const res = await page.request.fetch(`/api/v1/${path}`, { method, headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, ...(data !== undefined ? { data } : {}) });
  expect(res.ok(), `${method} ${path}: ${await res.text()}`).toBeTruthy();
  return (await res.json()) as T;
}

interface Credential {
  credentialId: string;
  isResidentCredential: boolean;
  privateKey: string;
  signCount: number;
  rpId?: string;
  userHandle?: string;
}

/** A device plugged into the browser of one page. */
class Device {
  private constructor(
    private readonly cdp: CDPSession,
    private readonly id: string,
  ) {}

  /** `phone`: remembers the account and checks the person. Otherwise a key that is only touched. */
  static async plug(page: Page, { phone, holds = [] }: { phone: boolean; holds?: Credential[] }): Promise<Device> {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: phone ? "internal" : "usb", hasResidentKey: phone, hasUserVerification: phone, isUserVerified: phone, automaticPresenceSimulation: true },
    });
    for (const credential of holds) await cdp.send("WebAuthn.addCredential", { authenticatorId, credential });
    return new Device(cdp, authenticatorId);
  }

  async credentials(): Promise<Credential[]> {
    return (await this.cdp.send("WebAuthn.getCredentials", { authenticatorId: this.id })).credentials as Credential[];
  }

  /** Taken away: gives back what it held. */
  async unplug(): Promise<Credential[]> {
    const held = await this.credentials();
    await this.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: this.id });
    await this.cdp.detach();
    return held;
  }
}

async function fillLogin(page: Page, email: string) {
  await page.goto("/ro/login");
  await page.getByLabel("Adresă de email").fill(email);
  await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "Autentificare", exact: true }).click();
}

async function newPage(browser: Browser): Promise<Page> {
  return (await browser.newContext()).newPage();
}

async function byCode(form: Locator, page: Page, button: string) {
  await form.getByLabel("Parola contului").fill(E2E_PASSWORD);
  await form.getByLabel("Cod din aplicația de autentificare").fill(await authenticatorCode(page, ANA.email));
  await form.getByRole("button", { name: button, exact: true }).click();
}

const mailed = (text: string) =>
  readFileSync(MAILBOX, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as { to: string; body: string })
    .some((m) => m.to === ANA.email && m.body.includes(text));

test.describe.serial("Sprint 22 — passkeys and security keys", () => {
  let ana: Page;
  let phone: Credential[] = [];
  let early: Credential[] = []; // the phone as it was after its first use
  let usb: Credential[] = [];
  let recovery: string[] = [];

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    const admin = await newPage(browser);
    await fillLogin(admin, KEYS_ADMIN_EMAIL);
    await completeMfa(admin, KEYS_ADMIN_EMAIL);
    const org = await call<{ id: string }>(admin, "POST", "organizations", { name: `E2E Chei SRL ${RUN}`, slug: `e2e-keys-${RUN}`, kind: "client" });
    await call(admin, "POST", `organizations/${org.id}/members`, { email: ANA.email, full_name: ANA.name, role: "client_user", initial_password: E2E_PASSWORD });
    await admin.context().close();
    ana = await newPage(browser);
    await fillLogin(ana, ANA.email);
    await completeMfa(ana, ANA.email);
  });

  test.afterAll(async () => {
    await ana?.context().close();
  });

  const list = () => ana.getByTestId("key-list").getByTestId("key");

  async function askToAdd(name: string) {
    await ana.getByRole("button", { name: "Adaugă o cheie…" }).click();
    const form = ana.getByTestId("key-add");
    await form.getByLabel("Numele cheii").fill(name);
    return form;
  }

  test("two are added, each device once", async () => {
    test.setTimeout(180_000);
    await ana.goto("/ro/app/settings");
    await expect(ana.getByTestId("keys")).toContainText("Nu ați adăugat încă niciuna");
    const device = await Device.plug(ana, { phone: true });
    await byCode(await askToAdd("Telefonul meu"), ana, "Adaugă o cheie");
    await expect(list()).toHaveCount(1);
    await expect(list().first()).toContainText("Intră fără parolă");
    await expect.poll(() => mailed("Telefonul meu")).toBe(true);

    // The same device again: the browser itself says no.
    const form = await askToAdd("Încă o dată");
    await expectAccessible(ana);
    await byCode(form, ana, "Adaugă o cheie");
    await expect(form.getByRole("alert")).toContainText("are deja o cheie");
    phone = await device.unplug();

    // Asked again without a new code, now with the other device.
    const key = await Device.plug(ana, { phone: false });
    await form.getByRole("button", { name: "Cere cheia din nou" }).click();
    await expect(list()).toHaveCount(2);
    usb = await key.unplug();
    const second = list().filter({ hasText: "Încă o dată" });
    await expect(second).not.toContainText("Intră fără parolă");
    await second.getByRole("button", { name: "Redenumește Încă o dată" }).click();
    await second.getByLabel("Numele cheii").fill("Cheia USB");
    await second.getByRole("button", { name: "Redenumește", exact: true }).click();
    await expect(list().filter({ hasText: "Cheia USB" })).toHaveCount(1);
    await expectAccessible(ana);
    await ana.goto("/en/app/settings");
    await expect(ana.getByTestId("keys")).toContainText("Codes of the app: on");
    await expectAccessible(ana);
  });

  test("the passkey signs in without a password, but not at another address", async ({ browser }) => {
    test.setTimeout(120_000);
    const page = await newPage(browser);
    const device = await Device.plug(page, { phone: true, holds: phone });
    // The same pages under another name, as a false site would serve them.
    await page.goto(`http://127.0.0.1:${WEB_PORT}/ro/login`);
    await page.getByRole("button", { name: "Intră cu un passkey" }).click();
    await expect(page.locator("#login-error")).toContainText(NO_ANSWER);
    expect((await device.credentials())[0]!.signCount).toBe(phone[0]!.signCount); // not even asked

    await page.goto("/ro/login");
    await expectAccessible(page);
    await page.getByRole("button", { name: "Intră cu un passkey" }).click();
    await expect(page).toHaveURL(/\/ro\/app\/client$/);
    early = await device.credentials();
    await page.goto("/ro/app/settings");
    await expect(page.getByTestId("session-current")).toContainText("Cu un passkey, fără parolă");
    await expect(page.getByTestId("own-events").locator("[data-action='auth.key_sign_in']")).toBeVisible();
    await page.getByRole("button", { name: /Deconectare/ }).click();
    await expect(page).toHaveURL(/\/login/);
    await page.getByRole("button", { name: "Intră cu un passkey" }).click();
    await expect(page).toHaveURL(/\/ro\/app\/client$/);
    phone = await device.unplug();
    await page.context().close();
  });

  test("a copy that is behind is refused, and the person is told", async ({ browser }) => {
    const page = await newPage(browser);
    await Device.plug(page, { phone: true, holds: early });
    await page.goto("/ro/login");
    await page.getByRole("button", { name: "Intră cu un passkey" }).click();
    await expect(page.locator("#login-error")).toContainText("Cheia nu a fost acceptată");
    await expect(page).toHaveURL(/\/login$/);
    await expect.poll(() => mailed("numărătoarea ei a dat înapoi")).toBe(true);
    await page.context().close();
  });

  test("the key that is only touched takes the place of the code", async ({ browser }) => {
    test.setTimeout(120_000);
    const page = await newPage(browser);
    const device = await Device.plug(page, { phone: false, holds: usb });
    await fillLogin(page, ANA.email);
    await expect(page).toHaveURL(/\/mfa$/);
    await expect(page.getByLabel("Cod de verificare")).toBeVisible();
    await page.getByRole("button", { name: "Folosește un passkey sau o cheie" }).click();
    await expect(page).toHaveURL(/\/ro\/app\/client$/);
    // And of the code of a page that asks again.
    await page.goto("/ro/app/settings");
    const card = page.locator("#recovery-codes");
    await card.getByRole("button", { name: "Creează coduri noi…" }).click();
    await card.getByLabel("Parola contului").fill(E2E_PASSWORD);
    await card.getByRole("button", { name: "Confirmă cu o cheie" }).click();
    const shown = card.getByTestId("recovery-codes").locator("li");
    await expect(shown).toHaveCount(10);
    recovery = await shown.allTextContents();
    usb = await device.unplug();
    await page.context().close();
  });

  test("with codes off a code opens nothing, and a recovery code leads back", async ({ browser }) => {
    test.setTimeout(180_000);
    await ana.goto("/ro/app/settings");
    let device = await Device.plug(ana, { phone: true, holds: phone });
    const codes = ana.getByTestId("codes-switch");
    await codes.getByRole("button", { name: "Oprește codurile…" }).click();
    await expect(codes.getByLabel("Cod din aplicația de autentificare")).toHaveCount(0);
    await codes.getByLabel("Parola contului").fill(E2E_PASSWORD);
    await codes.getByRole("button", { name: "Oprește codurile", exact: true }).click();
    await expect(codes).toContainText("Codurile aplicației: oprite");
    await expect(ana.getByRole("button", { name: "Șterge Cheia USB" })).toHaveCount(0);
    await expectAccessible(ana);
    phone = await device.unplug();

    const page = await newPage(browser);
    await fillLogin(page, ANA.email);
    await expect(page.getByLabel("Cod de verificare")).toHaveCount(0);
    await expectAccessible(page);
    await page.getByLabel("Cod de recuperare").fill(await authenticatorCode(page, ANA.email));
    await page.getByRole("button", { name: "Verifică", exact: true }).click();
    await expect(page.getByText("Codurile aplicației nu sunt acceptate.", { exact: false })).toBeVisible();
    await expect(page).toHaveURL(/\/mfa$/);
    await page.getByLabel("Cod de recuperare").fill(recovery[0]!);
    await page.getByRole("button", { name: "Verifică", exact: true }).click();
    await expect(page).toHaveURL(/\/ro\/app\/client$/);
    await page.goto("/ro/app/settings");
    const again = page.getByTestId("codes-switch");
    await again.getByRole("button", { name: "Repornește codurile…" }).click();
    await again.getByLabel("Parola contului").fill(E2E_PASSWORD);
    await again.getByRole("button", { name: "Repornește codurile", exact: true }).click();
    await expect(again).toContainText("Codurile aplicației: pornite");
    await page.context().close();

    // A lost key is taken off; whoever holds it does not get in.
    await ana.goto("/ro/app/settings");
    const lost = list().filter({ hasText: "Telefonul meu" });
    await lost.getByRole("button", { name: "Șterge Telefonul meu" }).click();
    await byCode(lost, ana, "Șterge Telefonul meu");
    await expect(list()).toHaveCount(1);
    const thief = await newPage(browser);
    device = await Device.plug(thief, { phone: true, holds: phone });
    await thief.goto("/ro/login");
    await thief.getByRole("button", { name: "Intră cu un passkey" }).click();
    await expect(thief.locator("#login-error")).toContainText("Cheia nu a fost acceptată");
    await thief.context().close();
  });
});
