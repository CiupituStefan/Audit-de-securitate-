import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { listMemberships, type OwnLists } from "@/lib/compliance";
import { OwnListsView } from "@/components/compliance/own-lists";
import { getSession } from "@/lib/server-api";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/control-lists">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Compliance" });
  return { title: t("listsTitle"), robots: { index: false } };
}

export default async function ControlListsPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Compliance");
  const session = await getSession(locale);
  // UI hint only: the API answers 404 or 403 to everybody else.
  const orgs = listMemberships(session?.user.memberships ?? []);
  const wanted = (await searchParams).org;
  const org = orgs.find((o) => o.organization_id === (Array.isArray(wanted) ? wanted[0] : wanted)) ?? orgs[0];
  const res = org ? await load<OwnLists>(`/organizations/${org.organization_id}/compliance/lists`, locale) : null;
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("listsTitle")}</h1>
        {org ? <p className="text-sm text-muted-foreground">{t("listsSubtitle", { name: org.organization_name })}</p> : null}
      </div>
      {orgs.length > 1 ? (
        <nav aria-label={t("organisation")} className="flex flex-wrap gap-3 text-sm">
          {orgs.map((o) => (
            <Link key={o.organization_id} href={`/app/control-lists?org=${o.organization_id}`} aria-current={o === org ? "page" : undefined} className={o === org ? "font-medium underline" : "text-primary hover:underline"}>
              {o.organization_name}
            </Link>
          ))}
        </nav>
      ) : null}
      {!res ? <Alert variant="info">{t("listsNoAccess")}</Alert> : res.ok ? <OwnListsView key={org?.organization_id} data={res.data} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
