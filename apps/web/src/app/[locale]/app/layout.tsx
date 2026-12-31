import { clientFixMemberships } from "@/lib/client-fix";
import { clientRiskMemberships } from "@/lib/client-risk";
import { exportMemberships } from "@/lib/data-export";
import { listMemberships } from "@/lib/compliance";
import { libraryMemberships } from "@/lib/library";
import { retentionMemberships } from "@/lib/retention";
import { logMemberships } from "@/lib/security-log";
import { signingMemberships } from "@/lib/signing";
import { ssoMemberships } from "@/lib/sso";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { Link, redirect } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { MEMBERS_READ_ROLES, workspaceFor } from "@/lib/roles";
import { auditManagerMemberships } from "@/lib/audits";
import { Logo } from "@/components/brand/logo";
import { Badge } from "@/components/ui/badge";
import { AppNav, type NavItem } from "@/components/layout/app-nav";
import { LanguageSwitcher } from "@/components/layout/language-switcher";
import { KeyGate, KeysProvider } from "@/components/keys/context";
import { NotificationBell } from "@/components/notifications/notification-bell";
import { SsoRequiredNotice } from "@/components/sso/required-notice";
import { SignOutButton } from "@/components/layout/sign-out-button";

export default async function AppLayout({ children, params }: LayoutProps<"/[locale]/app">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);

  // Authoritative check against the API on every request (no client-side trust).
  const session = await getSession(locale);
  if (!session) return redirect({ href: "/login", locale });
  if (session.status !== "authenticated") return redirect({ href: "/mfa", locale });

  const { user } = session;
  const t = await getTranslations("Shell");
  const tr = await getTranslations("Roles");
  const workspaces = new Set(user.memberships.map(workspaceFor));
  const items: NavItem[] = [
    ...(workspaces.has("auditor") ? [{ href: "/app/auditor", label: "auditorDashboard" } as const] : []),
    ...(workspaces.has("client") ? [{ href: "/app/client", label: "clientPortal" } as const] : []),
    // Every organisation member can list the audits they participate in; access is resolved by the API.
    ...(user.memberships.length > 0 || user.is_platform_admin ? [{ href: "/app/operations", label: "operations" } as const] : []),
    ...(user.memberships.length > 0 || user.is_platform_admin ? [{ href: "/app/calendar", label: "calendar" } as const] : []),
    ...(user.memberships.length > 0 || user.is_platform_admin ? [{ href: "/app/audits", label: "audits" } as const] : []),
    ...(user.memberships.length > 0 ? [{ href: "/app/assets", label: "assets" } as const] : []),
    // Sprint 04: technical audit engine (every endpoint re-checks access server-side).
    ...(user.memberships.length > 0 || user.is_platform_admin ? [{ href: "/app/technical", label: "technical" } as const] : []),
    ...(user.memberships.length > 0 || user.is_platform_admin ? [{ href: "/app/vulnerabilities", label: "vulnerabilities" } as const] : []),
    ...(user.memberships.length > 0 || user.is_platform_admin ? [{ href: "/app/reports", label: "reports" } as const] : []),
    // Sprint 08: questionnaire templates (UI hint; the API re-checks every call).
    ...(auditManagerMemberships(user.memberships).length > 0 ? [{ href: "/app/questionnaires", label: "questionnaires" } as const] : []),
    // Sprint 09: risk methodologies (same authors as questionnaire templates; the API re-checks).
    ...(auditManagerMemberships(user.memberships).length > 0 ? [{ href: "/app/risk-methodologies", label: "riskMethodologies" } as const] : []),
    // Sprint 14: the client's risks across audits (its members; the API re-checks).
    ...(clientRiskMemberships(user.memberships).length > 0 ? [{ href: "/app/client-risks", label: "clientRisks" } as const] : []),
    // Sprint 16: the client's problems to fix across audits (its members; the API re-checks).
    ...(clientFixMemberships(user.memberships).length > 0 ? [{ href: "/app/client-fixes", label: "clientFixes" } as const] : []),
    // Sprint 17: published conclusions side by side (the client), and an organisation's own
    // lists of controls (its administrators); the API re-checks.
    ...(clientFixMemberships(user.memberships).length > 0 ? [{ href: "/app/compliance", label: "compliance" } as const] : []),
    ...(listMemberships(user.memberships).length > 0 ? [{ href: "/app/control-lists", label: "controlLists" } as const] : []),
    // Sprint 10: the client's document library (client admins and users; the API re-checks).
    ...(libraryMemberships(user.memberships).length > 0 ? [{ href: "/app/documents", label: "documents" } as const] : []),
    // Sprint 12: retention, holds and disposal (administrators; the API re-checks).
    ...(retentionMemberships(user.memberships).length > 0 ? [{ href: "/app/retention", label: "retention" } as const] : []),
    // Sprint 18: a copy of the client's own data (its administrators; the API re-checks).
    ...(exportMemberships(user.memberships).length > 0 ? [{ href: "/app/data-export", label: "dataExport" } as const] : []),
    // Sprint 20: who did what (those who may read the log; the API re-checks).
    ...(logMemberships(user.memberships).length > 0 ? [{ href: "/app/security-log", label: "securityLog" } as const] : []),
    // Proof of asset control lives on client organisations (own or linked).
    ...(user.memberships.length > 0 ? [{ href: "/app/ownership", label: "ownership" } as const] : []),
    // Sprint 13: single sign-on (the organisation's administrators; the API re-checks).
    ...(ssoMemberships(user.memberships).length > 0 ? [{ href: "/app/sso", label: "sso" } as const] : []),
    ...(signingMemberships(user.memberships).length > 0 ? [{ href: "/app/signing", label: "signing" } as const] : []),
    ...(user.memberships.some((m) => MEMBERS_READ_ROLES.includes(m.role)) ? [{ href: "/app/members", label: "members" } as const] : []),
    { href: "/app/notifications", label: "notifications" },
    // UI hint only: every /admin endpoint re-checks is_platform_admin server-side.
    ...(user.is_platform_admin ? [{ href: "/app/admin", label: "admin" } as const] : []),
    { href: "/app/settings", label: "settings" },
  ];
  const membership = user.memberships[0];

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <aside className="flex shrink-0 flex-col gap-6 bg-ink p-4 text-ink-foreground md:w-64 md:p-5">
        <Link href="/" aria-label="CYBERAUDIT PRO" className="px-1">
          <Logo inverse />
        </Link>
        <AppNav items={items} />
        <div className="mt-auto hidden rounded-md border border-white/10 p-3 text-xs md:block">
          <p className="text-ink-muted">{t("organization")}</p>
          <p className="mt-1 font-medium text-white" data-testid="org-name">
            {membership ? membership.organization_name : t("noOrganization")}
          </p>
          {membership ? <p className="mt-0.5 text-ink-muted">{tr(membership.role)}</p> : null}
          {user.is_platform_admin ? <p className="mt-0.5 text-[#7fa6ff]">{t("platformAdmin")}</p> : null}
          {session.sso_organization ? (
            <p className="mt-2 text-ink-muted" data-testid="sso-session">
              {t("ssoSession")}
            </p>
          ) : null}
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-16 items-center justify-end gap-3 border-b bg-card px-4 sm:px-6">
          <span className="mr-auto truncate text-sm font-medium" data-testid="user-name">
            {user.full_name}
          </span>
          {user.mfa_enabled ? (
            <Badge variant="success" className="hidden sm:inline-flex">
              <ShieldCheck aria-hidden className="size-3" />
              {t("mfaOn")}
            </Badge>
          ) : (
            <Badge variant="warning" className="hidden sm:inline-flex">
              <ShieldAlert aria-hidden className="size-3" />
              {t("mfaOff")}
            </Badge>
          )}
          <NotificationBell />
          <LanguageSwitcher persistToAccount />
          <SignOutButton />
        </header>
        <main id="main" className="flex-1 p-4 sm:p-6 lg:p-8">
          <SsoRequiredNotice organizations={session.sso_required} />
          <KeysProvider hasKeys={session.has_keys} codesOff={session.codes_off}>
            <KeyGate required={session.key_required}>{children}</KeyGate>
          </KeysProvider>
        </main>
      </div>
    </div>
  );
}
