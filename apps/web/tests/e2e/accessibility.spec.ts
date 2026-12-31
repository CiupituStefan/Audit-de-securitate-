import { expect, test } from "@playwright/test";
import { crawlAccessible, expectAccessible } from "./a11y";
import { A11Y_ADMIN_EMAIL, E2E_PASSWORD } from "./constants";
import { completeMfa } from "./mfa";

/**
 * Sprint 15 — accessibility of the public and sign-in pages and of the administrator's
 * pages, and the main flows by keyboard alone. The other roles are checked at the end of
 * the suites that create their data (`crawlAccessible`).
 */
test.describe.serial("accessibility", () => {
  for (const lang of ["ro", "en"]) {
    test(`public and sign-in pages (${lang})`, async ({ page }) => {
      for (const path of ["", "/contact", "/privacy", "/terms", "/cookies", "/login", "/login?sso=failed", "/forgot-password", "/reset-password", "/accept-invitation", "/unknown"]) {
        await page.goto(`/${lang}${path}`);
        await page.waitForLoadState("networkidle");
        await expectAccessible(page);
      }
      // With error messages, and on a phone.
      await page.goto(`/${lang}/login`);
      await page.locator("form button[type=submit]").click();
      await expect(page.locator("[aria-invalid=true]")).toHaveCount(2);
      await expectAccessible(page);
      await page.setViewportSize({ width: 375, height: 800 });
      for (const path of ["", "/login"]) {
        await page.goto(`/${lang}${path}`);
        await expectAccessible(page);
      }
    });
  }

  test("signing in, the menu and a form work by keyboard alone", async ({ page }) => {
    await page.goto("/en/login");
    // The first stop is the link that skips the header.
    await page.keyboard.press("Tab");
    await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
    const email = page.getByLabel("Email address");
    const reach = async (target: ReturnType<typeof page.locator>, limit = 60) => {
      for (let i = 0; i < limit; i++) {
        if (await target.evaluate((e) => e === document.activeElement)) return;
        await page.keyboard.press("Tab");
      }
      throw new Error("not reachable with the Tab key");
    };
    await reach(email);
    // An empty form says what is missing and keeps the focus usable.
    await page.keyboard.press("Enter");
    await expect(page.locator("[aria-invalid=true]")).toHaveCount(2);
    await reach(email);
    await page.keyboard.type(A11Y_ADMIN_EMAIL);
    await page.keyboard.press("Tab");
    await page.keyboard.type(E2E_PASSWORD);
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/en\/mfa$/);
    await expectAccessible(page);
    await completeMfa(page, A11Y_ADMIN_EMAIL);

    const link = page.getByRole("navigation").getByRole("link", { name: "Administrare", exact: true }); // the account's language
    await reach(link);
    // Whoever does not use a mouse must see where they are.
    const outline = await link.evaluate((e) => {
      const s = getComputedStyle(e);
      return { ring: s.boxShadow !== "none", outline: s.outlineStyle !== "none" && s.outlineWidth !== "0px" };
    });
    expect(outline.ring || outline.outline).toBe(true);
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { level: 1, name: "Administrarea platformei" })).toBeVisible();
    await expect(page.getByTestId("csp-report-only")).toHaveCount(0); // the policy is enforced

    const signOut = page.getByRole("button", { name: "Deconectare" });
    await reach(signOut, 80);
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/ro(\/login)?$/);
  });

  test("the platform administrator's pages", async ({ page }) => {
    test.setTimeout(180_000);
    await page.goto("/ro/login");
    await page.getByLabel("Adresă de email").fill(A11Y_ADMIN_EMAIL);
    await page.getByLabel("Parolă", { exact: true }).fill(E2E_PASSWORD);
    await page.getByRole("button", { name: "Autentificare", exact: true }).click();
    await completeMfa(page, A11Y_ADMIN_EMAIL);
    await crawlAccessible(page, { atLeast: 10 });
  });
});
