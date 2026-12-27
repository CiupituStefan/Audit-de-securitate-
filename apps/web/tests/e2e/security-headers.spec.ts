import { expect, test } from "@playwright/test";
import { CSP_PROBE } from "./constants";

/** Sprint 15 — the Content-Security-Policy of the pages, in a real browser. */
declare global {
  interface Window {
    __injected?: string[];
  }
}

test.describe("content security policy", () => {
  test("a script put into the page does not run and is reported", async ({ page }) => {
    // What a missing escape would give an attacker: markup inside our own page, which
    // keeps its headers. The address is the one tests/e2e/csp-teardown.ts looks for.
    await page.route(`**${CSP_PROBE}`, async (route) => {
      const response = await route.fetch();
      const body = (await response.text()).replace(
        "</body>",
        `<script>(window.__injected ??= []).push("inline")</script>
         <script nonce="guess">(window.__injected ??= []).push("nonce")</script>
         <script src="/icon.svg"></script>
         <img src="/missing.png" onerror='(window.__injected ??= []).push("handler")'>
         <base href="https://attacker.example/"></body>`,
      );
      await route.fulfill({ response, body });
    });
    const report = page.waitForRequest((r) => r.url().endsWith("/api/v1/security/csp-reports"));
    await page.goto(CSP_PROBE);
    await report;
    // The page has rendered itself again by now: the same through its own document.
    await page.evaluate(() => {
      document.body.insertAdjacentHTML(
        "beforeend",
        `<a id="js" href='javascript:(window.__injected ??= []).push("link")'>x</a>
         <img src="/missing.png" onerror='(window.__injected ??= []).push("late handler")'>`,
      );
      document.getElementById("js")!.click();
    });
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => window.__injected ?? [])).toEqual([]);
    expect(await page.evaluate(() => document.baseURI)).not.toContain("attacker.example");
  });

  test("a new nonce for every response, never cached; unknown addresses too", async ({ request }) => {
    const seen = new Set<string>();
    for (const path of ["/ro", "/ro", "/en/login", "/ro/unknown", "/ro/unknown.html"]) {
      const res = await request.get(path);
      const csp = res.headers()["content-security-policy"];
      const nonce = /'nonce-([^']+)'/.exec(csp)![1];
      seen.add(nonce);
      expect(csp).not.toContain("unsafe-eval");
      expect(res.headers()["cache-control"]).toContain("no-store");
      const scripts = (await res.text()).match(/<script[^>]*>/g)!;
      expect(scripts.length).toBeGreaterThan(3);
      for (const s of scripts) expect(s, path).toContain(`nonce="${nonce}"`);
    }
    expect(seen.size).toBe(5);
    expect((await request.get("/api/v1/health/live")).headers()["content-security-policy"]).toContain("default-src 'none'");
  });

  test("an unknown address shows the translated page", async ({ page }) => {
    await page.goto("/ro/nu/exista");
    await expect(page.getByRole("heading", { name: "Pagina nu a fost găsită" })).toBeVisible();
    await page.goto("/en/missing.html");
    await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
  });
});
