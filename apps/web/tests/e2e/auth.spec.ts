import { expect, test, type Page } from "@playwright/test";
import { E2E_PASSWORD } from "./constants";
import { completeMfa } from "./mfa";
import { totp } from "./totp";

async function signIn(page: Page, email: string, locale = "ro") {
  await page.goto(`/${locale}/login`);
  const labels = locale === "ro" ? { email: "Adresă de email", password: "Parolă" } : { email: "Email address", password: "Password" };
  await page.getByLabel(labels.email).fill(email);
  await page.getByLabel(labels.password, { exact: true }).fill(E2E_PASSWORD);
  await page.getByRole("button", { name: locale === "ro" ? "Autentificare" : "Sign in", exact: true }).click();
}

test.describe("authentication", () => {
  test("client-side validation messages are localised", async ({ page }) => {
    await page.goto("/ro/login");
    await page.getByRole("button", { name: "Autentificare", exact: true }).click();
    await expect(page.getByText("Introduceți adresa de email.")).toBeVisible();
    await expect(page.getByText("Introduceți parola.")).toBeVisible();

    await page.goto("/en/login");
    await page.getByLabel("Email address").fill("not-an-email");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByText("Enter a valid email address.")).toBeVisible();
  });

  test("invalid credentials show the API's localised error", async ({ page }) => {
    await page.goto("/ro/login");
    await page.getByLabel("Adresă de email").fill("nobody@example.com");
    await page.getByLabel("Parolă", { exact: true }).fill("wrong-password");
    await page.getByRole("button", { name: "Autentificare", exact: true }).click();
    await expect(page.locator("#login-error")).toHaveText("Adresa de email sau parola este incorectă.");
  });

  test("client user reaches the client portal; language preference follows the account", async ({ page }) => {
    await signIn(page, "client.user@acme.example.com");
    await completeMfa(page, "client.user@acme.example.com"); // R34: mandatory for client users too
    await expect(page).toHaveURL(/\/ro\/app\/client$/);
    await expect(page.getByRole("heading", { level: 1, name: "Portal client" })).toBeVisible();
    await expect(page.getByTestId("org-name")).toHaveText("ACME Industries SRL (Demo)");
    // Honest empty state: no fabricated audits.
    await expect(page.getByText("Nu a fost deschis încă niciun audit")).toBeVisible();

    // Switch to English while signed in -> persisted to the account.
    await page.getByRole("group", { name: "Schimbă limba" }).getByRole("button", { name: "en" }).click();
    await expect(page).toHaveURL(/\/en\/app\/client$/);
    await expect(page.getByRole("heading", { level: 1, name: "Client portal" })).toBeVisible();

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/en\/login$/);

    // Signing in from the Romanian page lands in the saved English preference.
    await signIn(page, "client.user@acme.example.com", "ro");
    await completeMfa(page, "client.user@acme.example.com");
    await expect(page).toHaveURL(/\/en\/app\/client$/);

    // Restore Romanian via settings.
    await page.goto("/en/app/settings");
    await page.getByLabel("Română").check();
    await page.getByRole("button", { name: "Save changes" }).click();
    await expect(page).toHaveURL(/\/ro\/app\/settings$/);
  });

  test("privileged auditor must enroll MFA before reaching the workspace", async ({ page }) => {
    await signIn(page, "lead.auditor@provider.example.com");
    await expect(page).toHaveURL(/\/ro\/mfa$/);
    await expect(page.getByRole("heading", { name: "Configurați verificarea în doi pași" })).toBeVisible();

    // The app shell is not reachable before MFA.
    await page.goto("/ro/app/auditor");
    await expect(page).toHaveURL(/\/ro\/mfa$/);

    await page.getByRole("button", { name: "Generează cheia de configurare" }).click();
    const secret = (await page.getByTestId("mfa-secret").textContent())!.trim();
    await page.getByLabel("Cod de verificare").fill(totp(secret));
    await page.getByRole("button", { name: "Confirmă și activează" }).click();

    await expect(page.getByTestId("recovery-codes").locator("li")).toHaveCount(10);
    await page.getByLabel("Am salvat codurile de recuperare").check();
    await page.getByRole("button", { name: "Continuă către platformă" }).click();

    await expect(page).toHaveURL(/\/ro\/app\/auditor$/);
    await expect(page.getByRole("heading", { level: 1, name: "Spațiu de lucru auditor" })).toBeVisible();
    await expect(page.getByText("MFA activ")).toBeVisible();
    // KPIs come from the database: one provider member, no members without MFA now.
    await expect(page.getByTestId("kpi-members")).toHaveText("1");
    await expect(page.getByTestId("kpi-membersWithoutMfa")).toHaveText("0");
    // Security log shows the real MFA event recorded during this test.
    // Sprint 20: in plain words, the event being the same.
    await expect(page.locator("tr[data-action='auth.mfa_enabled']").getByRole("cell", { name: "Activarea aplicației de autentificare" })).toBeVisible();
    // Sprint 02: audit management exists; with no audits the dashboard shows a real empty state.
    await expect(page.getByText("Nu există încă audituri. Creați primul audit din pagina „Audituri”.")).toBeVisible();

    // Next sign-in requires the TOTP code (a later time-step, replay-protected).
    await page.getByRole("button", { name: "Deconectare" }).click();
    // Sign-out is asynchronous (API call, then client redirect): wait for it to finish,
    // otherwise the next navigation can race the redirect.
    await expect(page).toHaveURL(/\/ro\/login$/);
    await signIn(page, "lead.auditor@provider.example.com");
    await expect(page.getByRole("heading", { name: "Verificare în doi pași" })).toBeVisible();
    await page.getByLabel("Cod de verificare").fill(totp(secret, 1));
    await page.getByRole("button", { name: "Verifică" }).click();
    await expect(page).toHaveURL(/\/ro\/app\/auditor$/);
  });

  test("password recovery never reveals whether an account exists", async ({ page }) => {
    await page.goto("/ro/login");
    await page.getByRole("link", { name: "Ați uitat parola?" }).click();
    await expect(page).toHaveURL(/\/ro\/forgot-password$/);
    await page.getByLabel("Adresă de email").fill("nobody@example.com");
    await page.getByRole("button", { name: "Trimite linkul de resetare" }).click();
    await expect(page.getByText("Dacă există un cont activ pentru această adresă", { exact: false })).toBeVisible();

    // A reset link without its token is refused client-side; nothing is sent.
    await page.goto("/ro/reset-password");
    await expect(page.getByText("Linkul este incomplet sau invalid.", { exact: false })).toBeVisible();
  });
});

