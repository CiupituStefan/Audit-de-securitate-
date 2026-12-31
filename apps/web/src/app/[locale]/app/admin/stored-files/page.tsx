import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import type { StoredFiles } from "@/lib/stored-files";
import { load } from "@/lib/audit-data";
import { getSession } from "@/lib/server-api";
import { StoredFilesView } from "@/components/admin/stored-files";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/admin/stored-files">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "StoredFiles" });
  return { title: t("title"), robots: { index: false } };
}

export default async function StoredFilesPage({ params }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  // The API enforces platform administration on every endpoint; this only hides the page.
  if (!session?.user.is_platform_admin) notFound();
  const t = await getTranslations("StoredFiles");
  const res = await load<StoredFiles>("/admin/stored-files", locale);
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href="/app/admin" className="w-fit text-sm text-primary hover:underline">
          {t("back")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>
      {res.ok ? <StoredFilesView data={res.data} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
