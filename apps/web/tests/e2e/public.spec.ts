import { expect, test } from "@playwright/test";

test.describe("public website", () => {
  test("defaults to Romanian and redirects / to /ro", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/ro$/);
    await expect(page.locator("html")).toHaveAttribute("lang", "ro");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Audituri de securitate cibernetică");
    await expect(page.getByText("Platformă în dezvoltare activă")).toBeVisible();
  });

  test("language switch to English persists across visits", async ({ page }) => {
    await page.goto("/ro");
    await page.getByRole("group", { name: "Schimbă limba" }).getByRole("button", { name: "en" }).click();
    await expect(page).toHaveURL(/\/en$/);
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Evidence-based cybersecurity audits");
    await page.goto("/");
    await expect(page).toHaveURL(/\/en$/);
  });

  test("unauthenticated users are redirected away from the app", async ({ page }) => {
    await page.goto("/ro/app/auditor");
    await expect(page).toHaveURL(/\/ro\/login$/);
  });
});
