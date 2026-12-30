import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { Removals } from "@/lib/people";
import { getSession } from "@/lib/server-api";
import { RemovalsView } from "@/components/people/removals";
import { PeopleSearch } from "@/components/people/search";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/admin/people">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "People" });
  return { title: t("adminTitle"), robots: { index: false } };
}

export default async function PeoplePage({ params }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  // The API enforces platform administration on every endpoint; this only hides the page.
  if (!session?.user.is_platform_admin) notFound();
  const t = await getTranslations("People");
  const res = await load<Removals>("/admin/people/removals", locale);
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href="/app/admin?tab=users" className="w-fit text-sm text-primary hover:underline">
          {t("backToUsers")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">{t("adminTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("adminSubtitle")}</p>
      </div>
      {res.ok ? <RemovalsView initial={res.data} me={session.user.id} hasPassword={session.user.has_password} /> : <Alert variant="error">{t("loadError")}</Alert>}
      <PeopleSearch path="/admin/people/search" links={false} />
    </div>
  );
}
