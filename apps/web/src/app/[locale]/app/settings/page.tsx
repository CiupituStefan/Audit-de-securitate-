import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import type { NotificationPreference } from "@/lib/types";
import { NotificationPreferences } from "@/components/settings/notification-preferences";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { MfaSection } from "@/components/settings/mfa-section";
import { PasswordForm } from "@/components/settings/password-form";
import { ProfileForm } from "@/components/settings/profile-form";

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
  const prefs = await load<NotificationPreference[]>("/notifications/preferences", locale);
  const tn = await getTranslations("Notifications");

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
      <Card>
        <CardHeader>
          <CardTitle>{t("profile")}</CardTitle>
        </CardHeader>
        <CardContent>
          <ProfileForm user={session.user} />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("security")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-8">
          <MfaSection enabled={session.user.mfa_enabled} />
          <div className="border-t pt-6">
            <h3 className="mb-4 text-sm font-semibold">{t("changePassword")}</h3>
            <PasswordForm />
          </div>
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
