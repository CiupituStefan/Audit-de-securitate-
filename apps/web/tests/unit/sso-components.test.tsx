import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { NextIntlClientProvider } from "next-intl";
import en from "@/messages/en.json";
import ro from "@/messages/ro.json";
import type { MySession, SsoConnection, SsoOverview } from "@/lib/sso";

vi.mock("@/i18n/navigation", () => ({
  useRouter: () => ({ refresh: () => undefined, push: () => undefined, replace: () => undefined }),
  usePathname: () => "/app",
  Link: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));

const { SsoAdmin } = await import("@/components/sso/sso-admin");
const { SsoRequiredNotice } = await import("@/components/sso/required-notice");
const { IdentitiesSection, SessionsSection } = await import("@/components/settings/sessions-section");
const { LoginForm } = await import("@/components/auth/login-form");
const { MfaSection } = await import("@/components/settings/mfa-section");

const render = (node: ReactNode, locale: "en" | "ro" = "en") =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? en : ro} timeZone="UTC">
      {node}
    </NextIntlClientProvider>,
  );

const at = "2026-12-27T10:00:00Z";
const ana = { id: "u1", full_name: "Ana Admin", email: "ana@example.test" };
const bob = { id: "u2", full_name: "Bob Admin", email: "bob@example.test" };
const connection: SsoConnection = {
  id: "c1",
  number: 1,
  status: "ACTIVE",
  display_name: "<img src=x onerror=alert(1)>",
  issuer: "https://login.example.test",
  client_id: "client-1",
  secret_expires_on: "2027-06-30",
  domains: [
    { domain: "example.test", proven_until: at },
    { domain: "old.example.test", proven_until: null },
  ],
  sso_required: false,
  author: ana,
  created_at: at,
  tested_at: at,
  tested_by: ana,
  last_test_error: null,
  approved_by: bob,
  approved_at: at,
  closed_by: null,
  closed_at: null,
  version: 3,
  can_approve: false,
};
const draft: SsoConnection = { ...connection, id: "c2", number: 2, status: "DRAFT", approved_by: null, approved_at: null, tested_at: null, tested_by: null };
const overview: SsoOverview = {
  redirect_uri: "https://app.example.test/api/v1/auth/sso/callback",
  required: false,
  administrators: 2,
  active: null,
  draft: null,
  previous: [],
  domains: [],
  members: [
    { user: ana, is_admin: true, identity_id: null, company_email: null, method: null, linked_at: null, last_login_at: null },
    { user: bob, is_admin: true, identity_id: "i1", company_email: "b.admin@example.test", method: "confirmed", linked_at: at, last_login_at: null },
  ],
  history: [],
};
const admin = (data: Partial<SsoOverview>, test?: "ok" | "failed", locale: "en" | "ro" = "en") => render(<SsoAdmin orgId="o1" data={{ ...overview, ...data }} test={test} />, locale);

describe("single sign-on administration", () => {
  it("starts without a connection: a form, the redirect address and the steps", () => {
    const html = admin({});
    expect(html).toContain('data-testid="no-connection"');
    expect(html).toContain('data-testid="draft-create"');
    expect(html).toContain(overview.redirect_uri);
    for (const name of ["Microsoft Entra ID", "Google Workspace", "Okta", "Keycloak"]) expect(html).toContain(name);
    expect(html).toContain("1 of 2 have linked");
    expect(html).not.toContain('data-testid="single-admin"');
    expect(admin({ administrators: 1 })).toContain('data-testid="single-admin"');
  });

  it("never puts a secret in the page and asks for it as a password", () => {
    const html = admin({ draft });
    expect(html).toMatch(/type="password"[^>]*autoComplete="new-password"|autoComplete="new-password"[^>]*type="password"/i);
    expect(html).toContain("Leave empty to keep the current secret");
  });

  it("offers approval only to whoever the API lets approve", () => {
    expect(admin({ draft })).not.toContain('data-testid="approve"');
    const tested = { ...draft, tested_at: at, tested_by: ana };
    const author = admin({ draft: tested });
    expect(author).not.toContain('data-testid="approve"');
    expect(author).toContain('data-testid="draft-waits"');
    expect(admin({ draft: { ...tested, can_approve: true } })).toContain('data-testid="approve"');
  });

  it("explains a failed test in both languages", () => {
    const failed = { ...draft, last_test_error: "email_domain" as const };
    expect(admin({ draft: failed }, "failed")).toContain("does not belong to a proven domain");
    expect(admin({ draft: failed }, "failed", "ro")).toContain("nu aparține unui domeniu dovedit");
    expect(admin({ draft }, "ok")).toContain("The test succeeded");
  });

  it("shows the connection in use, escaped, with the domain whose proof ran out", () => {
    const html = admin({ active: { ...connection, sso_required: true }, required: true });
    expect(html).toContain("&lt;img src=x");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("not proven");
    expect(html).toContain('data-testid="lift"');
    expect(html).toContain('data-testid="disable"');
    expect(admin({ active: connection })).not.toContain('data-testid="lift"');
  });

  it("names the person in the history of links", () => {
    const html = admin({ history: [{ id: "h1", action: "linked", actor: bob, details: { user_id: "u2" }, created_at: at }] });
    expect(html).toContain("Account linked: Bob Admin");
  });
});

describe("the person's side", () => {
  const session: MySession = { id: "s1", current: true, auth_method: "password", mfa_method: "totp", organization_name: null, created_at: at, last_seen_at: at, expires_at: at, ip_address: "192.0.2.1", user_agent: "Mozilla/5.0 (X11; Linux) Firefox/140.0" };

  it("lists sessions; the current one cannot be closed from here", () => {
    const one = render(<SessionsSection sessions={[session]} />);
    expect(one).toContain("Firefox, Linux");
    expect(one).not.toContain("Close session");
    expect(one).not.toContain("Close all other sessions");
    const two = render(<SessionsSection sessions={[session, { ...session, id: "s2", current: false, auth_method: "sso", organization_name: "Firma SA" }]} />);
    expect(two).toContain("With the company account: Firma SA");
    expect(two).toContain("Close all other sessions");
  });

  it("warns before removing the only way in", () => {
    const identity = { id: "i1", organization_name: "Firma SA", company_email: "a@example.test", linked_at: at, last_login_at: null };
    expect(render(<IdentitiesSection identities={[identity]} hasPassword={false} />)).toContain("This account has no password");
    expect(render(<IdentitiesSection identities={[identity]} hasPassword />)).not.toContain("This account has no password");
    // Sprint 22 (R134): the authenticator is replaced without one.
    expect(render(<MfaSection enabled hasPassword={false} />)).toContain("Replace authenticator…");
  });

  it("offers the company account at sign-in, except while confirming a link", () => {
    expect(render(<LoginForm />)).toContain("Sign in with your company account");
    expect(render(<LoginForm />, "ro")).toContain("Intră cu contul companiei");
    expect(render(<LoginForm confirmLink />)).not.toContain("Sign in with your company account");
  });

  it("names the organisations a password session leaves closed", () => {
    expect(render(<SsoRequiredNotice organizations={[]} />)).toBe("");
    expect(render(<SsoRequiredNotice organizations={[{ organization_id: "o1", organization_name: "Firma SA" }]} />)).toContain("To open Firma SA");
  });
});
