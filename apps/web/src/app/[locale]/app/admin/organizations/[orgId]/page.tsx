import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { Ending } from "@/lib/data-export";
import { getSession } from "@/lib/server-api";
import { EndingView } from "@/components/admin/ending";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/admin/organizations/[orgId]">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Ending" });
  return { title: t("title"), robots: { index: false } };
}

export default async function EndingPage({ params }: Props) {
  const { locale: raw, orgId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  // The API enforces platform administration on every endpoint; this only hides the page.
  if (!session?.user.is_platform_admin) notFound();
  const t = await getTranslations("Ending");
  const res = await load<Ending>(`/admin/organizations/${encodeURIComponent(orgId)}/ending`, locale);
  if (!res.ok && (res.status === 404 || res.status === 422)) notFound();
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href="/app/admin?tab=organizations" className="w-fit text-sm text-primary hover:underline">
          {t("back")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        {res.ok ? <p className="text-sm text-muted-foreground">{res.data.organization_name}</p> : null}
      </div>
      {res.ok ? <EndingView initial={res.data} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
