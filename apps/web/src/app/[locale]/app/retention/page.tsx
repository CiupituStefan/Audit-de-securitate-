import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { retentionMemberships, type ClientRetention, type RetentionOverview } from "@/lib/retention";
import { getSession } from "@/lib/server-api";
import { ClientRetentionView } from "@/components/retention/client-retention";
import { ProviderRetention } from "@/components/retention/provider-retention";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/retention">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Retention" });
  return { title: t("title"), robots: { index: false } };
}

export default async function RetentionPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Retention");
  const session = await getSession(locale);
  // UI hint only: the API answers 404 or 403 to everybody else.
  const orgs = retentionMemberships(session?.user.memberships ?? []);
  const wanted = (await searchParams).org;
  const org = orgs.find((o) => o.organization_id === (Array.isArray(wanted) ? wanted[0] : wanted)) ?? orgs[0];
  const provider = org?.organization_kind === "provider";
  let body = <Alert variant="info">{t("noAccess")}</Alert>;
  if (org) {
    const base = `/organizations/${org.organization_id}/retention`;
    const failed = <Alert variant="error">{t("loadError")}</Alert>;
    if (provider) {
      const res = await load<RetentionOverview>(base, locale);
      body = res.ok ? <ProviderRetention data={res.data} /> : failed;
    } else {
      const res = await load<ClientRetention>(`${base}/client`, locale);
      body = res.ok ? <ClientRetentionView data={res.data} /> : failed;
    }
  }
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        {org ? <p className="text-sm text-muted-foreground">{t(provider ? "subtitle" : "subtitleClient", { name: org.organization_name })}</p> : null}
      </div>
      {orgs.length > 1 ? (
        <nav aria-label={t("organisation")} className="flex flex-wrap gap-3 text-sm">
          {orgs.map((o) => (
            <Link key={o.organization_id} href={`/app/retention?org=${o.organization_id}`} aria-current={o === org ? "page" : undefined} className={o === org ? "font-medium underline" : "text-primary hover:underline"}>
              {o.organization_name}
            </Link>
          ))}
        </nav>
      ) : null}
      {body}
    </div>
  );
}
