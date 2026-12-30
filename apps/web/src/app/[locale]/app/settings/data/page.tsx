import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { MyData } from "@/lib/people";
import { getSession } from "@/lib/server-api";
import { MyDataView } from "@/components/people/my-data";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/settings/data">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "People" });
  return { title: t("myTitle"), robots: { index: false } };
}

export default async function MyDataPage({ params }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("People");
  const session = await getSession(locale);
  if (!session) return null; // layout already redirects
  const res = await load<MyData>("/users/me/personal-data", locale);
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href="/app/settings" className="w-fit text-sm text-primary hover:underline">
          {t("backToSettings")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">{t("myTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("mySubtitle")}</p>
      </div>
      {res.ok ? (
        <MyDataView initial={res.data} hasPassword={session.user.has_password} />
      ) : res.status === 403 ? (
        <Alert variant="info" data-testid="password-session">
          {t("passwordSession")}
        </Alert>
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
