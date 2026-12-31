import { expect, test } from "@playwright/test";

test.describe("public website", () => {
  test("defaults to Romanian and redirects / to /ro", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/ro$/);
    await expect(page.locator("html")).toHaveAttribute("lang", "ro");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Audituri de securitate cibernetică");
    await expect(page.getByText("Conturile se primesc doar prin invitație")).toBeVisible();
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

  test("the footer leads to contact and to the public texts, which say that they are a draft", async ({ page }) => {
    await page.goto("/ro");
    const links = page.getByRole("navigation", { name: "Pagini utile" });
    await links.getByRole("link", { name: "Contact" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Contact");
    // Nobody filled in who runs this installation: said, not made up.
    await expect(page.getByTestId("operator-missing")).toBeVisible();
    for (const name of ["Confidențialitate", "Termeni de utilizare", "Cookie-uri"]) {
      await page.getByRole("navigation", { name: "Pagini utile" }).getByRole("link", { name }).click();
      await expect(page.getByRole("heading", { level: 1 })).toHaveText(name === "Confidențialitate" ? "Confidențialitatea datelor" : name);
      await expect(page.getByTestId("legal-draft")).toBeVisible();
    }
    await page.goto("/en/privacy");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Privacy");
  });

  test("unauthenticated users are redirected away from the app", async ({ page }) => {
    await page.goto("/ro/app/auditor");
    await expect(page).toHaveURL(/\/ro\/login$/);
  });
});
