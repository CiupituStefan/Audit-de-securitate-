import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import type { MyIdentity, MySession } from "@/lib/sso";
import type { NotificationPreference } from "@/lib/types";
import { NotificationPreferences } from "@/components/settings/notification-preferences";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { MfaSection } from "@/components/settings/mfa-section";
import { PasswordForm } from "@/components/settings/password-form";
import { IdentitiesSection, SessionsSection } from "@/components/settings/sessions-section";
import { Alert } from "@/components/ui/alert";
import { ProfileForm } from "@/components/settings/profile-form";
import { EmailSection, OwnEvents, PlatformAdminOffer, RecoverySection } from "@/components/settings/account-security";
import { KeysSection } from "@/components/settings/keys-section";
import type { AccountSecurity, OwnEvent } from "@/lib/account";
import type { Keys } from "@/lib/keys";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/settings">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Settings" });
  return { title: t("title"), robots: { index: false } };
}

export default async function SettingsPage({ params }: PageProps<"/[locale]/app/settings">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Settings");
  const session = await getSession(locale);
  if (!session) return null; // layout already redirects
  const [prefs, sessions, identities, security, events, keys] = await Promise.all([
    load<NotificationPreference[]>("/notifications/preferences", locale),
    load<MySession[]>("/users/me/sessions", locale),
    load<MyIdentity[]>("/users/me/identities", locale),
    load<AccountSecurity>("/users/me/security", locale),
    load<OwnEvent[]>("/users/me/security/events?limit=20", locale),
    load<Keys>("/users/me/keys", locale),
  ]);
  const hasPassword = session.user.has_password;
  const tn = await getTranslations("Notifications");
  const tk = await getTranslations("Keys");
  const te = await getTranslations("EmailChange");
  const tp = await getTranslations("PlatformAdmins");
  const offer = security.ok ? security.data.platform_admin_offer : null;
  // A session through the company's sign-in service does not decide about the whole account.
  const bySso = session.auth_method === "sso";

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
      {session.key_required ? (
        <Alert variant="warning" data-testid="key-required">
          {tk(keys.ok && keys.data.keys.length > 0 ? "requiredSignIn" : "required")}
        </Alert>
      ) : null}
      {offer ? (
        <Card id="platform-admin">
          <CardHeader>
            <CardTitle>{tp("offerTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <PlatformAdminOffer until={offer.expires_at} hasPassword={hasPassword} />
          </CardContent>
        </Card>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("profile")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ProfileForm user={session.user} />
        </CardContent>
      </Card>
      <Card id="security">
        <CardHeader>
          <CardTitle>{t("security")}</CardTitle>
          <p className="text-sm text-muted-foreground">{t("securityHelp")}</p>
        </CardHeader>
        <CardContent className="flex flex-col gap-8">
          {security.ok ? (
            <div id="email">
              <h3 className="mb-4 text-sm font-semibold">{te("title")}</h3>
              <EmailSection email={session.user.email} change={security.data.email_change} canChange={hasPassword && !bySso} />
            </div>
          ) : (
            <Alert variant="error">{t("securityError")}</Alert>
          )}
          <div className="border-t pt-6">
            <MfaSection enabled={session.user.mfa_enabled} hasPassword={hasPassword} recovered={security.ok && security.data.recovery_sign_in} />
          </div>
          {security.ok && session.user.mfa_enabled ? (
            <div id="recovery-codes" className="border-t pt-6">
              <h3 className="mb-4 text-sm font-semibold">{t("codes")}</h3>
              <RecoverySection state={security.data} />
            </div>
          ) : null}
          <div className="border-t pt-6">
            <h3 className="mb-4 text-sm font-semibold">{t("changePassword")}</h3>
            {hasPassword ? (
              <PasswordForm />
            ) : (
              <Alert variant="info" data-testid="no-password">
                {t("noPassword")}
              </Alert>
            )}
          </div>
        </CardContent>
      </Card>
      {session.user.mfa_enabled ? (
        <Card id="keys">
          <CardHeader>
            <CardTitle>{tk("title")}</CardTitle>
          </CardHeader>
          <CardContent>
            {keys.ok ? (
              <KeysSection state={keys.data} hasPassword={hasPassword} recovered={security.ok && security.data.recovery_sign_in} />
            ) : (
              <Alert variant="error">{t("securityError")}</Alert>
            )}
          </CardContent>
        </Card>
      ) : null}
      <Card id="sessions">
        <CardHeader>
          <CardTitle>{t("sessions")}</CardTitle>
        </CardHeader>
        <CardContent>{sessions.ok ? <SessionsSection sessions={sessions.data} /> : <p className="text-sm text-muted-foreground">{t("sessionsError")}</p>}</CardContent>
      </Card>
      {identities.ok ? (
        <Card id="identities">
          <CardHeader>
            <CardTitle>{t("identities")}</CardTitle>
          </CardHeader>
          <CardContent>
            <IdentitiesSection identities={identities.data} hasPassword={hasPassword} />
          </CardContent>
        </Card>
      ) : null}
      <Card id="events">
        <CardHeader>
          <CardTitle>{t("events")}</CardTitle>
        </CardHeader>
        <CardContent>{events.ok ? <OwnEvents initial={events.data} /> : <p className="text-sm text-muted-foreground">{t("securityError")}</p>}</CardContent>
      </Card>
      <Card id="data">
        <CardHeader>
          <CardTitle>{t("myData")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          <p>{t("myDataHelp")}</p>
          <Link href="/app/settings/data" className="w-fit font-medium text-primary underline underline-offset-2">
            {t("myDataLink")}
          </Link>
        </CardContent>
      </Card>
      <Card id="notifications">
        <CardHeader>
          <CardTitle>{tn("preferences")}</CardTitle>
        </CardHeader>
        <CardContent>
          {prefs.ok ? <NotificationPreferences initial={prefs.data} /> : <p className="text-sm text-muted-foreground">{tn("loadError")}</p>}
        </CardContent>
      </Card>
    </div>
  );
}
