import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { TokenPasswordForm } from "@/components/auth/token-password-form";

export async function generateMetadata({ params }: PageProps<"/[locale]/accept-invitation">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Recovery" });
  return { title: t("invitation.title"), robots: { index: false } };
}

export default async function Page({ params }: PageProps<"/[locale]/accept-invitation">) {
  const { locale: raw } = await params;
  setRequestLocale(raw as "ro" | "en");
  const t = await getTranslations("Recovery");
  return (
    <div className="flex flex-col gap-8">
      <div className="space-y-1.5">
        <h1 className="text-2xl font-semibold tracking-tight">{t("invitation.title")}</h1>
        <p className="text-sm text-muted-foreground">{t("invitation.subtitle")}</p>
      </div>
      <TokenPasswordForm endpoint="/auth/invitations/accept" />
      <p className="text-sm text-muted-foreground">{t("invitation.companyAccount")}</p>
      <Link href="/login" className="border-t pt-4 text-sm text-muted-foreground hover:text-foreground">
        {t("backToLogin")}
      </Link>
    </div>
  );
}
