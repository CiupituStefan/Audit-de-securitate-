import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { EmailLink } from "@/components/auth/email-link";

export async function generateMetadata({ params }: PageProps<"/[locale]/confirm-email">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "EmailChange" });
  return { title: t("confirmTitle"), robots: { index: false } };
}

export default async function Page({ params }: PageProps<"/[locale]/confirm-email">) {
  const { locale } = await params;
  setRequestLocale(locale as "ro" | "en");
  const t = await getTranslations("EmailChange");
  const tr = await getTranslations("Recovery");
  return (
    <div className="flex flex-col gap-8">
      <div className="space-y-1.5">
        <h1 className="text-2xl font-semibold tracking-tight">{t("confirmTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("confirmSubtitle")}</p>
      </div>
      <EmailLink what="confirm" />
      <Link href="/login" className="border-t pt-4 text-sm text-muted-foreground hover:text-foreground">
        {tr("backToLogin")}
      </Link>
    </div>
  );
}
