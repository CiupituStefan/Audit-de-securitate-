import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { redirect } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { homePathFor } from "@/lib/roles";
import { Alert } from "@/components/ui/alert";
import { LoginForm } from "@/components/auth/login-form";

export async function generateMetadata({ params }: PageProps<"/[locale]/login">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Login" });
  return { title: t("title"), robots: { index: false } };
}

export default async function LoginPage({ params, searchParams }: PageProps<"/[locale]/login">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  // Sprint 13: how a sign-in with the company account ended.
  const { sso, ended } = await searchParams;
  const confirmLink = sso === "confirm";
  const session = await getSession(locale);
  if (session?.status === "authenticated") redirect({ href: confirmLink ? "/link-account" : homePathFor(session.user), locale });
  if (session && sso !== "failed") redirect({ href: confirmLink ? "/mfa?sso=confirm" : "/mfa", locale });
  const t = await getTranslations("Login");

  return (
    <div className="flex flex-col gap-8">
      <div className="space-y-1.5">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>
      {ended ? (
        <Alert variant="warning" data-testid="session-ended">
          {t("ended")}
        </Alert>
      ) : null}
      {sso === "failed" ? (
        <Alert variant="error" data-testid="sso-failed">
          {t("ssoFailed")}
        </Alert>
      ) : null}
      {confirmLink ? (
        <Alert variant="info" data-testid="sso-confirm">
          {t("ssoConfirm")}
        </Alert>
      ) : null}
      <LoginForm confirmLink={confirmLink} />
    </div>
  );
}
