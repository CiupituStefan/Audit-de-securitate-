import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

/**
 * Sprint 15: automated accessibility check (axe, WCAG 2.2 levels A and AA). Automated
 * rules find only part of the problems, so a green run is not a statement of conformity.
 */
const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const TABS = 3;
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g;

/** Serious and critical problems of the page as it is now, one line each. */
export async function problems(page: Page): Promise<string[]> {
  const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  return violations
    .filter((v) => v.impact === "serious" || v.impact === "critical")
    .flatMap((v) => v.nodes.slice(0, 3).map((n) => `${new URL(page.url()).pathname} ${v.id}: ${n.target.join(" ")} — ${n.failureSummary?.split("\n")[1]?.trim()}`));
}

export async function expectAccessible(page: Page): Promise<void> {
  expect(await problems(page)).toEqual([]);
}

/** One kind of page: the address with its identifiers and numbers taken out. */
const HUB = /^\/ro\/app(\/(auditor|client|audits(\/:id)?))?$/;
const kind = (path: string) =>
  path
    .replace(UUID, ":id")
    // Sprint 17: the pages of a framework and of a control name them in the address.
    .replace(/\b(framework|control)=[^&]+/g, "$1=:id")
    .replace(/\d+/g, "n");

/**
 * Every kind of page this signed-in person can reach by following links, in Romanian and
 * then in English. `only` limits it to one module (and the audit pages that lead to it).
 * The tabs share the session of `page`,
 * which is left where it was. `first`: pages to start from, when the links alone could lead
 * to the same page of an audit that has nothing on it.
 */
export async function crawlAccessible(page: Page, { only = /./, atLeast, first = [] }: { only?: RegExp; atLeast: number; first?: string[] }): Promise<void> {
  const seen = new Set<string>();
  const queue: string[] = [];
  const scanned: string[] = [];
  const found: string[] = [];
  const add = (path: string) => {
    if (seen.has(kind(path)) || !path.startsWith("/ro/app")) return;
    if (!only.test(path) && !HUB.test(kind(path))) return;
    seen.add(kind(path));
    queue.push(path);
  };
  const tabs = await Promise.all(Array.from({ length: TABS }, () => page.context().newPage()));
  const visit = async (tab: Page, path: string, follow: boolean) => {
    const response = await tab.goto(path);
    expect(response?.status(), path).toBe(200);
    expect(response?.headers()["content-security-policy"], path).toContain("'nonce-");
    await tab.waitForLoadState("networkidle");
    if (follow) for (const href of await tab.locator("a[href]").evaluateAll((all) => all.map((a) => a.getAttribute("href") ?? ""))) add(href);
    if (only.test(path)) {
      // Closed sections are invisible to the check, so they are opened first.
      await tab.locator("details:not([open])").evaluateAll((all) => all.forEach((d) => ((d as HTMLDetailsElement).open = true)));
      found.push(...(await problems(tab)));
      if (follow) scanned.push(path);
    }
  };
  const run = async (next: () => string | undefined, follow: boolean) => {
    // In rounds, so that links found by one tab reach the others.
    for (let batch = tabs.map(next); batch.some(Boolean); batch = tabs.map(next)) {
      await Promise.all(batch.map((path, i) => (path ? visit(tabs[i], path, follow) : undefined)));
    }
  };
  first.forEach(add);
  add("/ro/app");
  await run(() => queue.shift(), true);
  const english = scanned.map((p) => p.replace(/^\/ro/, "/en"));
  await run(() => english.shift(), false);
  await Promise.all(tabs.map((t) => t.close()));
  console.log(`accessibility: ${scanned.length} kinds of page, in two languages`);
  expect(found).toEqual([]);
  expect(scanned.length, scanned.map(kind).join("\n")).toBeGreaterThanOrEqual(atLeast);
}
