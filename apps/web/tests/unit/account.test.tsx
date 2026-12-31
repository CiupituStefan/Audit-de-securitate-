import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import { canEnd, GRANT_OUTCOMES, VIAS, type AccountSecurity, type OwnEvent, type PlatformAdmin, type PlatformAdminProposal, type PlatformAdmins } from "@/lib/account";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { EmailSection, OwnEvents, PlatformAdminOffer, RecoverySection } = await import("@/components/settings/account-security");
const { EmailLink } = await import("@/components/auth/email-link");
const { PlatformAdminsView } = await import("@/components/admin/platform-admins");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const at = "2026-12-30T10:00:00Z";
const who = (id: string, name = id) => ({ id, full_name: name, email: `${id}@example.test` });
const state = (over: Partial<AccountSecurity> = {}): AccountSecurity => ({
  has_password: true,
  recovery_codes_left: 8,
  recovery_codes_made_at: at,
  recovery_sign_in: false,
  recovery_codes_few: false,
  email_change: null,
  platform_admin_offer: null,
  ...over,
});
const admin = (id: string, over: Partial<PlatformAdmin> = {}): PlatformAdmin => ({
  user: who(id, `<b>${id}</b>`),
  email: `${id}@example.test`,
  is_active: true,
  is_me: false,
  since: at,
  via: "earlier",
  proposed_by: null,
  approved_by: null,
  ...over,
});
const proposal = (over: Partial<PlatformAdminProposal> = {}): PlatformAdminProposal => ({
  id: "g1",
  state: "proposed",
  full_name: "<i>Mara</i>",
  email: "mara@example.test",
  new_account: true,
  reason: "<script>x</script>",
  proposed_by: who("root1"),
  proposed_at: at,
  approved_by: null,
  expires_at: at,
  can_approve: true,
  mine: false,
  ...over,
});
const view = (over: Partial<PlatformAdmins>, locale: "en" | "ro" = "en") =>
  render(<PlatformAdminsView hasPassword data={{ administrators: [admin("root1", { is_me: true }), admin("root2")], proposals: [], past: [], can_propose: true, offer_days: 7, ...over }} />, locale);

describe("words", () => {
  it("exist in both languages for every value the API can send", () => {
    for (const m of [en.PlatformAdmins, ro.PlatformAdmins]) {
      expect(Object.keys(m.vias).sort()).toEqual([...VIAS].sort());
      expect(Object.keys(m.outcomes).sort()).toEqual([...GRANT_OUTCOMES].sort());
      expect(Object.keys(m.states).sort()).toEqual(["approved", "proposed"]);
    }
  });
});

describe("the address", () => {
  it("shows what waits and lets it be withdrawn", () => {
    const html = render(<EmailSection email="ana@example.test" canChange change={{ new_email: "noua@example.test", requested_at: at, expires_at: at }} />, "ro");
    expect(html).toContain("ana@example.test");
    expect(html).toContain("Am trimis un link la noua@example.test");
    expect(html).toContain("Renunță la schimbare");
  });
  it("cannot be changed without the account's own password", () => {
    const html = render(<EmailSection email="ana@example.test" canChange={false} change={null} />);
    expect(html).toContain("sign in with the password");
    expect(html).not.toContain("<button");
  });
  it("changes with a button, never by opening the page", () => {
    const html = render(<EmailLink what="confirm" />);
    expect(html).toContain("Checking the link");
    expect(html).not.toContain("is now");
  });
});

describe("recovery codes", () => {
  it("warns when few are left", () => {
    expect(render(<RecoverySection state={state()} />)).toContain("8 codes left");
    expect(render(<RecoverySection state={state()} />)).not.toContain("Make new codes now");
    const few = render(<RecoverySection state={state({ recovery_codes_left: 2, recovery_codes_few: true })} />, "ro");
    expect(few).toContain("2 coduri rămase");
    expect(few).toContain("Faceți coduri noi acum");
    expect(render(<RecoverySection state={state({ recovery_codes_left: 0, recovery_codes_few: true })} />)).toContain("No code left");
  });
});

describe("own events", () => {
  const event = (over: Partial<OwnEvent>): OwnEvent => ({ id: 1, occurred_at: at, action: "auth.login", what: "Sign-in", outcome: "success", by_administrator: false, ip_address: "192.0.2.7", browser: null, ...over });
  it("say where, what failed, and nothing about the administrator", () => {
    const html = render(<OwnEvents initial={[event({}), event({ id: 2, outcome: "failure" }), event({ id: 3, by_administrator: true, ip_address: null })]} />);
    expect(html.match(/192\.0\.2\.7/g)).toHaveLength(2);
    expect(html.match(/failed/g)).toHaveLength(1);
    expect(html).toContain("by an administrator");
    expect(html).not.toContain("Show more");
  });
  it("go on after a full page", () => {
    expect(render(<OwnEvents initial={Array.from({ length: 20 }, (_, i) => event({ id: 40 - i }))} />)).toContain("Show more");
  });
});

describe("platform administrators", () => {
  it("are listed with whose decision it was, as text", () => {
    const html = view({ administrators: [admin("root1", { is_me: true }), admin("root2", { via: "application", proposed_by: who("root1"), approved_by: who("root3") }), admin("root4", { via: "command_line" })] });
    expect(html).toContain("proposed by root1, approved by root3");
    expect(html).toContain("command line");
    expect(html).toContain("&lt;b&gt;root2&lt;/b&gt;");
    expect(html).toContain("Give up the role");
    expect(html).toContain("Take the role back");
  });
  it("never offer to remove the last active one", () => {
    const [a, b] = [admin("a"), admin("b", { is_active: false })];
    expect(canEnd(a, [a, b])).toBe(false);
    expect(canEnd(b, [a, b])).toBe(true);
    const html = view({ administrators: [admin("root1", { is_me: true })], can_propose: false }, "ro");
    expect(html).toContain("Sunteți singurul administrator activ");
    expect(html).not.toContain("Renunță la rol");
    expect(html).not.toContain("Propune un administrator");
  });
  it("whoever proposed cannot approve", () => {
    const mine = view({ proposals: [proposal({ mine: true, can_approve: false })] });
    expect(mine).toContain("Another administrator has to approve");
    expect(mine).not.toContain("Approve…");
    expect(mine).toContain("Withdraw the proposal");
    const other = view({ proposals: [proposal()] });
    expect(other).toContain("Approve…");
    expect(other).toContain("&lt;script&gt;");
    expect(other).not.toContain("<script>");
  });
  it("closed ones say how, also without an account", () => {
    const html = view({ past: [{ id: "p", full_name: null, outcome: "expired", since: null, closed_at: at, closed_by: null, reason: null }] }, "ro");
    expect(html).toContain("Persoană fără cont");
    expect(html).toContain("Propunere expirată");
  });
  it("the offer gives nothing until it is accepted", () => {
    const html = render(<PlatformAdminOffer until={at} hasPassword />, "ro");
    expect(html).toContain("Până nu acceptați, nu aveți niciun drept nou");
    expect(html).toContain("Acceptă rolul");
    expect(html).toContain("Refuză");
  });
});
