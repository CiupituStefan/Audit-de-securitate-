import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import type { PlatformAdmins } from "@/lib/account";
import { load } from "@/lib/audit-data";
import { getSession } from "@/lib/server-api";
import { PlatformAdminsView } from "@/components/admin/platform-admins";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/admin/administrators">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "PlatformAdmins" });
  return { title: t("title"), robots: { index: false } };
}

export default async function AdministratorsPage({ params }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  // The API enforces platform administration on every endpoint; this only hides the page.
  if (!session?.user.is_platform_admin) notFound();
  const t = await getTranslations("PlatformAdmins");
  const res = await load<PlatformAdmins>("/admin/platform-admins", locale);
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href="/app/admin" className="w-fit text-sm text-primary hover:underline">
          {t("back")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>
      {res.ok ? <PlatformAdminsView data={res.data} hasPassword={session.user.has_password} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
