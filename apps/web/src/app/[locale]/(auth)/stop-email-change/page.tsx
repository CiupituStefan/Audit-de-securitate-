import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { EmailLink } from "@/components/auth/email-link";

export async function generateMetadata({ params }: PageProps<"/[locale]/stop-email-change">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "EmailChange" });
  return { title: t("stopTitle"), robots: { index: false } };
}

export default async function Page({ params }: PageProps<"/[locale]/stop-email-change">) {
  const { locale } = await params;
  setRequestLocale(locale as "ro" | "en");
  const t = await getTranslations("EmailChange");
  const tr = await getTranslations("Recovery");
  return (
    <div className="flex flex-col gap-8">
      <div className="space-y-1.5">
        <h1 className="text-2xl font-semibold tracking-tight">{t("stopTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("stopSubtitle")}</p>
      </div>
      <EmailLink what="stop" />
      <Link href="/login" className="border-t pt-4 text-sm text-muted-foreground hover:text-foreground">
        {tr("backToLogin")}
      </Link>
    </div>
  );
}
