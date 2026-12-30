import { execFileSync } from "node:child_process";
import { expect, test, type Browser, type Locator, type Page } from "@playwright/test";
import { crawlAccessible, expectAccessible } from "./a11y";
import { E2E_PASSWORD, PEOPLE_ADMIN2_EMAIL, PEOPLE_ADMIN_EMAIL, WEB_URL } from "./constants";
import { authenticatorCode, completeMfa } from "./mfa";

/**
 * Sprint 19 — people who leave, through the UI, against the real stack (synthetic data).
 *
 * A client's administrator ends a colleague's access and hands their work over. The
 * colleague sees where they appear, downloads their copy and asks to be removed. One
 * platform administrator prepares, another approves; the person stops it. Carrying it out
 * needs at least a day of waiting, which the database enforces, so that part is tested in
 * apps/api/tests/test_person_removal.py.
 */

const RUN = `p${Date.now().toString(36)}`;
const LEAD = { email: `lead.${RUN}@firm-e2e.example.com`, name: "Lia Lead" };
const CLARA = { email: `clara.${RUN}@client-e2e.example.com`, name: "Clara Client" };
const DAN = { email: `dan.${RUN}@client-e2e.example.com`, name: "Dan Client" };
const ULA = { email: `ula.${RUN}@client-e2e.example.com`, name: `Ula Pleacă ${RUN}` };
const INVITED = `nou.${RUN}@client-e2e.example.com`;
const OUTSIDER = `Zoe <b>Extern</b> ${RUN}`;

const isoDate = (offsetDays = 0) => new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);

async function send(page: Page, method: string, path: string, data?: unknown) {
  const csrf = (await page.context().cookies()).find((c) => c.name === "ca_csrf")?.value ?? "";
  return page.request.fetch(`/api/v1/${path}`, { method, headers: { "X-CSRF-Token": csrf, Origin: WEB_URL }, ...(data !== undefined ? { data } : {}) });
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

test.describe.serial("Sprint 19 — people who leave", () => {
  let first: Page;
  let second: Page;
  let lead: Page;
  let clara: Page;
  let dan: Page;
  let ula: Page;
  let clientId = "";
  let ulaId = "";

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(240_000);
    first = await signIn(browser, PEOPLE_ADMIN_EMAIL);
    second = await signIn(browser, PEOPLE_ADMIN2_EMAIL);
    const provider = await call<{ id: string }>(first, "POST", "organizations", { name: `E2E Firma P ${RUN}`, slug: `e2e-pfirm-${RUN}`, kind: "provider" });
    clientId = (await call<{ id: string }>(first, "POST", "organizations", { name: `E2E Oameni SRL ${RUN}`, slug: `e2e-pclient-${RUN}`, kind: "client" })).id;
    for (const [org, u, role] of [
      [provider.id, LEAD, "lead_auditor"],
      [clientId, CLARA, "client_admin"],
      [clientId, DAN, "client_admin"],
      [clientId, ULA, "client_user"],
    ] as const) {
      await call(first, "POST", `organizations/${org}/members`, { email: u.email, full_name: u.name, role, initial_password: E2E_PASSWORD });
    }
    await call(first, "POST", `organizations/${provider.id}/clients`, { client_organization_id: clientId });
    lead = await signIn(browser, LEAD.email);
    clara = await signIn(browser, CLARA.email);
    dan = await signIn(browser, DAN.email);
    ula = await signIn(browser, ULA.email);
    const me = async (p: Page) => (await call<{ user: { id: string } }>(p, "GET", "auth/session")).user.id;
    ulaId = await me(ula);
    const audit = await call<{ id: string }>(lead, "POST", "audits", {
      provider_organization_id: provider.id,
      client_organization_id: clientId,
      title: `Audit cu plecări ${RUN}`,
      lead_auditor_id: await me(lead),
      start_date: isoDate(),
      end_date: isoDate(30),
    });
    for (const title of ["Politica de parole", "Lista furnizorilor"]) {
      await call(lead, "POST", `audits/${audit.id}/requests`, { kind: "document", title, due_date: isoDate(10), assignee_user_id: ulaId });
    }
    await call(clara, "POST", `organizations/${clientId}/assets`, { name: "Server de fișiere", asset_type: "server", environment: "production", criticality: "high", owner_name: OUTSIDER, owner_email: `zoe.${RUN}@example.com` });
  });

  test.afterAll(async () => {
    for (const p of [first, second, lead, clara, dan, ula]) await p?.context().close();
  });

  async function confirm(form: Locator, page: Page, email: string, button: string | RegExp, reason?: string) {
    if (reason !== undefined) await form.getByLabel("Motivul", { exact: true }).fill(reason);
    await form.getByLabel("Parola contului").fill(E2E_PASSWORD);
    await form.getByLabel("Cod din aplicația de autentificare").fill(await authenticatorCode(page, email));
    await form.getByRole("button", { name: button, exact: true }).click();
  }

  test("an invitation nobody accepted is taken back", async () => {
    await clara.goto(`/ro/app/members?org=${clientId}`);
    await clara.getByLabel("Nume complet").fill("Nou Venit");
    await clara.getByLabel("Adresă de email").fill(INVITED);
    await clara.getByRole("button", { name: "Trimite invitația" }).click();
    const row = clara.getByTestId(`member-${INVITED}`);
    await expect(row).toContainText("Invitație în așteptare");
    await row.getByRole("button", { name: "Retrage invitația…" }).click();
    await clara.getByRole("group", { name: "Retrage invitația…" }).getByRole("button", { name: "Retrage", exact: true }).click();
    await expect(clara.getByText("Invitația a fost retrasă.")).toBeVisible();
    await expect(row).toHaveCount(0);
  });

  test("the person sees where they appear and downloads their copy", async () => {
    test.setTimeout(120_000);
    await ula.goto("/ro/app/settings");
    await ula.getByRole("link", { name: "Deschide „Datele mele”" }).click();
    await expect(ula.getByRole("heading", { name: "Datele mele", level: 1 })).toBeVisible();
    const places = ula.getByTestId("places");
    await expect(places.locator("[data-place=log]")).toContainText("Jurnalul nu poate fi schimbat");
    await expect(places.locator("[data-place=operations]")).toBeVisible();
    await expect(ula.getByText("Nu este o ștergere completă")).toBeVisible();
    const card = ula.getByTestId("my-copy");
    const [file] = await Promise.all([ula.waitForEvent("download", { timeout: 60_000 }), confirm(card, ula, ULA.email, "Descarcă copia")]);
    expect(file.suggestedFilename()).toBe("my-data.zip");
    const archive = (await file.path())!;
    const read = (name: string) => execFileSync("python3", ["-I", "-c", "import sys, zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))", archive, name], { encoding: "utf8" });
    expect(read("data/account.json")).toContain(ULA.email);
    const all = ["data/account.json", "data/memberships.json", "data/sessions.json", "data/actions.json", "tables/actions.csv"].map(read).join("\n");
    expect(all).not.toContain("Politica de parole");
    expect(all).not.toContain(CLARA.email);
    expect(all).not.toMatch(/password_hash|token_hash|mfa_secret/);
    await expect(card.getByText("Copia a fost descărcată.")).toBeVisible();
    await expect(card.getByLabel("Parola contului")).toHaveValue("");
  });

  test("leaving shows what is open and hands it over", async () => {
    await clara.goto(`/ro/app/members?org=${clientId}`);
    const row = clara.getByTestId(`member-${ULA.email}`);
    await row.getByRole("button", { name: "Încheie accesul…" }).click();
    const panel = clara.getByTestId("leave-panel");
    await expect(panel.getByRole("heading")).toBeFocused();
    await expect(panel.locator("[data-kind=requests]")).toContainText("Cereri de documente și informații: 2");
    await panel.locator("[data-kind=requests] summary").click();
    await expect(panel).toContainText("Politica de parole");
    await expectAccessible(clara);
    await panel.getByLabel("Cine preia").selectOption({ label: `${DAN.name} (${DAN.email})` });
    await panel.getByRole("button", { name: "Încheie accesul", exact: true }).click();
    await expect(clara.getByTestId("departure")).toContainText(`2 din 2 către ${DAN.name}`);
    await expect(row).toContainText("Dezactivat");
    await expectAccessible(clara);

    await dan.goto("/ro/app/notifications");
    await expect(dan.getByText(/Ați preluat 2 elemente/)).toBeVisible();
    expect((await send(ula, "GET", `organizations/${clientId}/assets`)).status()).toBe(404);
    // Nothing is left in their name.
    await row.getByRole("button", { name: "Lucrări deschise…" }).click();
    await expect(panel).toContainText("Nu este nimic deschis");
    await panel.getByRole("button", { name: "Anulează" }).click();
  });

  test("a removal is asked for, prepared, approved by another and stopped", async () => {
    test.setTimeout(300_000);
    await ula.goto("/ro/app/settings/data");
    const mine = ula.getByTestId("my-removal");
    await expect(mine).toContainText("Nimic nu împiedică eliminarea acum.");
    await mine.getByRole("button", { name: "Cere eliminarea…" }).click();
    await confirm(mine, ula, ULA.email, "Cere eliminarea", `${ULA.name} nu mai lucrează aici`);
    await expect(mine.getByRole("alert").filter({ hasText: "nu poate conține numele" })).toBeVisible();
    await confirm(mine, ula, ULA.email, "Cere eliminarea", "Nu mai am legătură cu această firmă");
    await expect(mine.getByTestId("removal-state")).toContainText("Cerută");

    await first.goto("/ro/app/notifications");
    await expect(first.getByText(/S-a cerut eliminarea unei persoane/).first()).toBeVisible();
    await first.goto("/ro/app/admin?tab=users");
    await first.getByRole("navigation", { name: "Administrarea platformei" }).getByRole("link", { name: "Datele persoanelor" }).click();
    const at = (p: Page) => p.getByTestId("removals").locator("li").filter({ hasText: ULA.email });
    await expect(at(first)).toContainText("Nu mai am legătură cu această firmă");
    await at(first).getByRole("button", { name: "Pregătește…" }).click();
    await confirm(at(first), first, PEOPLE_ADMIN_EMAIL, "Pregătește");
    await expect(at(first)).toContainText("Ați pregătit cererea; o aprobă alt administrator.");
    await expect(at(first).getByRole("button", { name: "Aprobă eliminarea…" })).toHaveCount(0);

    await second.goto("/ro/app/admin/people");
    await at(second).getByRole("button", { name: "Aprobă eliminarea…" }).click();
    await expectAccessible(second);
    await confirm(at(second), second, PEOPLE_ADMIN2_EMAIL, "Aprobă eliminarea");
    await expect(at(second)).toHaveAttribute("data-status", "SCHEDULED");
    await expect(at(second)).toContainText("Se face după");

    await ula.reload();
    await expect(mine.getByTestId("removal-state")).toContainText("Programată");
    await mine.getByRole("button", { name: "Oprește eliminarea" }).click();
    await expect(mine.getByTestId("removal-state")).toContainText("Contul rămâne.");
    await second.reload();
    await expect(at(second)).toHaveAttribute("data-status", "CANCELLED");
    await expect(at(second).getByRole("button")).toHaveCount(0);
  });

  test("an organisation's administrator asks for a former member and sees only their own side", async () => {
    test.setTimeout(120_000);
    await clara.goto(`/ro/app/members?org=${clientId}`);
    await clara.getByTestId(`member-${ULA.email}`).getByRole("button", { name: "Eliminare de pe platformă…" }).click();
    const panel = clara.getByTestId("removal-panel");
    await expect(panel.getByTestId("removal-state")).toHaveCount(0); // the earlier request was not theirs
    await confirm(panel, clara, CLARA.email, "Cere eliminarea", "A cerut în scris, la plecare");
    await expect(panel.getByTestId("removal-state")).toContainText("Cerută");
    await expectAccessible(clara);
    await panel.getByRole("button", { name: "Oprește eliminarea" }).click();
    await expect(panel.getByTestId("removal-state")).toContainText("Oprită");
  });

  test("people without an account are found where they are named", async () => {
    await clara.goto(`/ro/app/members?org=${clientId}`);
    const box = clara.getByTestId("people-search");
    await box.getByLabel("Nume sau adresă").fill(`extern</b> ${RUN}`);
    await box.getByRole("button", { name: "Caută" }).click();
    await expect(box).toContainText("Un rezultat.");
    await expect(box).toContainText(OUTSIDER);
    expect(decodeURIComponent(clara.url())).not.toContain("extern"); // the words are in no address
    await expectAccessible(clara);
    await box.getByRole("link", { name: "Activ" }).click();
    await expect(clara.getByRole("textbox", { name: "Proprietar / responsabil" })).toHaveValue(OUTSIDER);

    await first.goto("/ro/app/admin/people");
    const all = first.getByTestId("people-search");
    await all.getByLabel("Nume sau adresă").fill(`zoe.${RUN}`);
    await all.getByRole("button", { name: "Caută" }).click();
    await expect(all).toContainText(`E2E Oameni SRL ${RUN}`);
    await expect(all.getByRole("link")).toHaveCount(0); // the platform's administrator does not open a client's records
  });

  test("nobody else gets in, and the pages are accessible", async () => {
    test.setTimeout(240_000);
    for (const p of [clara, lead, ula]) {
      expect((await p.goto("/ro/app/admin/people"))?.status()).toBe(404);
      expect((await send(p, "GET", "admin/people/removals")).status()).toBe(403);
      expect((await send(p, "GET", `admin/people/users/${ulaId}/places`)).status()).toBe(403);
    }
    expect((await send(lead, "GET", `organizations/${clientId}/people/${ulaId}/removal`)).status()).toBe(404);
    expect((await send(lead, "POST", `organizations/${clientId}/people/search`, { q: "Zoe" })).status()).toBe(404);
    await crawlAccessible(clara, { only: /\/app\/(members|settings)/, atLeast: 3 });
    await crawlAccessible(first, { only: /\/app\/admin/, atLeast: 6, first: [`/ro/app/admin/people/${ulaId}`] });
  });
});
