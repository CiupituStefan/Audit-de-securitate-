import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { getSession } from "@/lib/server-api";
import { ssoMemberships, type SsoOverview } from "@/lib/sso";
import { SsoAdmin } from "@/components/sso/sso-admin";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/sso">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Sso" });
  return { title: t("title"), robots: { index: false } };
}

export default async function SsoPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Sso");
  const session = await getSession(locale);
  // UI hint only: the API answers 404 or 403 to everybody else.
  const orgs = ssoMemberships(session?.user.memberships ?? []);
  const { org: wanted, test } = await searchParams;
  const org = orgs.find((o) => o.organization_id === (Array.isArray(wanted) ? wanted[0] : wanted)) ?? orgs[0];
  const res = org ? await load<SsoOverview>(`/organizations/${org.organization_id}/sso`, locale) : null;
  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        {org ? <p className="text-sm text-muted-foreground">{t("subtitle", { name: org.organization_name })}</p> : null}
      </div>
      {orgs.length > 1 ? (
        <nav aria-label={t("organisation")} className="flex flex-wrap gap-3 text-sm">
          {orgs.map((o) => (
            <Link key={o.organization_id} href={`/app/sso?org=${o.organization_id}`} aria-current={o === org ? "page" : undefined} className={o === org ? "font-medium underline" : "text-primary hover:underline"}>
              {o.organization_name}
            </Link>
          ))}
        </nav>
      ) : null}
      {!org ? <Alert variant="info">{t("noAccess")}</Alert> : null}
      {res && !res.ok ? <Alert variant="error">{t("loadError")}</Alert> : null}
      {org && res?.ok ? <SsoAdmin orgId={org.organization_id} data={res.data} test={test === "ok" || test === "failed" ? test : undefined} /> : null}
    </div>
  );
}
