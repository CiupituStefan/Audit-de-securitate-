import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { PersonPlaces } from "@/lib/people";
import { getSession } from "@/lib/server-api";
import { PlacesList } from "@/components/people/places";
import { AskForPerson } from "@/components/people/removals";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

type Props = PageProps<"/[locale]/app/admin/people/[userId]">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "People" });
  return { title: t("personTitle"), robots: { index: false } };
}

export default async function PersonPage({ params }: Props) {
  const { locale: raw, userId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  // The API enforces platform administration on every endpoint; this only hides the page.
  if (!session?.user.is_platform_admin) notFound();
  const t = await getTranslations("People");
  const res = await load<PersonPlaces>(`/admin/people/users/${encodeURIComponent(userId)}/places`, locale);
  if (!res.ok && (res.status === 404 || res.status === 422)) notFound();
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href="/app/admin/people" className="w-fit text-sm text-primary hover:underline">
          {t("backToRequests")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">{t("personTitle")}</h1>
        {res.ok ? <p className="break-all text-sm text-muted-foreground">{t("personSubtitle", { name: res.data.user.full_name, email: res.data.user.email })}</p> : null}
      </div>
      {res.ok ? <PlacesList places={res.data.places} /> : <Alert variant="error">{t("loadError")}</Alert>}
      <Card data-testid="ask-person">
        <CardHeader>
          <CardTitle>{t("askTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          <p>{t("askHelp")}</p>
          <Alert variant="warning">{t("notErasure")}</Alert>
          {userId === session.user.id ? <p>{t("askYourself")}</p> : <AskForPerson userId={userId} hasPassword={session.user.has_password} />}
        </CardContent>
      </Card>
    </div>
  );
}
