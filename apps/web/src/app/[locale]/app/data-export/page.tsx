import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { exportMemberships, type DataExports } from "@/lib/data-export";
import { getSession } from "@/lib/server-api";
import { DataExportView } from "@/components/data-export/data-export";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/data-export">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "DataExport" });
  return { title: t("title"), robots: { index: false } };
}

export default async function DataExportPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("DataExport");
  const session = await getSession(locale);
  // UI hint only: the API answers 404 or 403 to everybody else.
  const orgs = exportMemberships(session?.user.memberships ?? []);
  const wanted = (await searchParams).org;
  const org = orgs.find((o) => o.organization_id === (Array.isArray(wanted) ? wanted[0] : wanted)) ?? orgs[0];
  const res = org ? await load<DataExports>(`/organizations/${org.organization_id}/data-export`, locale) : null;
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        {org ? <p className="text-sm text-muted-foreground">{t("subtitle", { name: org.organization_name })}</p> : null}
      </div>
      {orgs.length > 1 ? (
        <nav aria-label={t("organisation")} className="flex flex-wrap gap-3 text-sm">
          {orgs.map((o) => (
            <Link key={o.organization_id} href={`/app/data-export?org=${o.organization_id}`} aria-current={o === org ? "page" : undefined} className={o === org ? "font-medium underline" : "text-primary hover:underline"}>
              {o.organization_name}
            </Link>
          ))}
        </nav>
      ) : null}
      {!org ? <Alert variant="info">{t("noAccess")}</Alert> : null}
      {res && !res.ok ? <Alert variant="error">{t("loadError")}</Alert> : null}
      {org && res?.ok ? <DataExportView key={org.organization_id} orgId={org.organization_id} initial={res.data} hasPassword={session?.user.has_password ?? true} /> : null}
    </div>
  );
}
