import { readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page } from "@playwright/test";
import { totp } from "./totp";

/**
 * Sprint 06.4 (R34): MFA is mandatory for every account, client users included.
 * After the password step a user lands on /mfa: the first time to enrol an
 * authenticator, afterwards to enter a code. This helper does what the user would do:
 * it enrols (and keeps the secret, like the user's authenticator app) or enters a fresh
 * code. Codes are never replayed: the API refuses a time step already used, so the
 * helper moves to the next step (within the API's +1 tolerance) or waits for it.
 */
const STORE = join(tmpdir(), `cyberaudit-e2e-mfa-${process.env.E2E_RUN_ID ?? "local"}.json`);

type Rec = { secret: string; lastStep: number };

function load(): Record<string, Rec> {
  try {
    return JSON.parse(readFileSync(STORE, "utf8")) as Record<string, Rec>;
  } catch {
    return {};
  }
}

function save(email: string, rec: Rec): void {
  const all = load();
  all[email] = rec;
  writeFileSync(STORE, JSON.stringify(all), { mode: 0o600 });
}

const nowStep = () => Math.floor(Date.now() / 30_000);

async function freshCode(page: Page, rec: Rec): Promise<{ code: string; step: number }> {
  for (;;) {
    const now = nowStep();
    const step = Math.max(now, rec.lastStep + 1);
    if (step <= now + 1) return { code: totp(rec.secret, step - now), step };
    await page.waitForTimeout((step - 1) * 30_000 - Date.now() + 500);
  }
}

/** After a change of address (Sprint 21) the authenticator is still the same. */
export function sameAuthenticator(before: string, after: string): void {
  save(after, load()[before]!);
}

/** A code for a page that asks who is there again (Sprint 18). */
export async function authenticatorCode(page: Page, email: string): Promise<string> {
  const rec = load()[email];
  expect(rec, `no authenticator enrolled by this test run for ${email}`).toBeTruthy();
  const { code, step } = await freshCode(page, rec!);
  save(email, { secret: rec!.secret, lastStep: step });
  return code;
}

/** Call right after submitting the password form. Returns when the user is in /app/. */
export async function completeMfa(page: Page, email: string): Promise<void> {
  await expect(page).toHaveURL(/\/(app\/.*|mfa(\?sso=confirm)?)$/);
  if (!/\/mfa$/.test(new URL(page.url()).pathname)) return;
  const enroll = page.getByRole("button", { name: /^(Generează cheia de configurare|Generate setup key)$/ });
  const verify = page.getByRole("button", { name: /^(Verifică|Verify)$/ });
  await expect(enroll.or(verify)).toBeVisible();
  const codeField = page.getByLabel(/^(Cod de verificare|Verification code)$/);
  if (await enroll.isVisible()) {
    await enroll.click();
    const secret = (await page.getByTestId("mfa-secret").textContent())!.trim();
    const step = nowStep();
    await codeField.fill(totp(secret));
    await page.getByRole("button", { name: /^(Confirmă și activează|Confirm and enable)$/ }).click();
    await page.getByLabel(/^(Am salvat codurile de recuperare|I have stored my recovery codes)$/).check();
    save(email, { secret, lastStep: step });
    await page.getByRole("button", { name: /^(Continuă către platformă|Continue to the platform)$/ }).click();
  } else {
    const rec = load()[email];
    expect(rec, `no authenticator enrolled by this test run for ${email}`).toBeTruthy();
    const { code, step } = await freshCode(page, rec!);
    await codeField.fill(code);
    save(email, { secret: rec!.secret, lastStep: step });
    await verify.click();
  }
  // Sprint 13: with a company account to link, the question about it comes first.
  await expect(page).toHaveURL(/\/(app\/|link-account)/);
}
