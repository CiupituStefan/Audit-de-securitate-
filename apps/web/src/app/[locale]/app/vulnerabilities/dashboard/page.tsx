import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { loadInventoryOrgs } from "@/lib/inventory-orgs";
import type { VulnDashboard } from "@/lib/vuln";
import { PageHeader } from "@/components/dashboard/page-header";
import { DashboardView } from "@/components/vuln/dashboard-view";
import { VulnNav } from "@/components/vuln/vuln-nav";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/vulnerabilities/dashboard">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("dashboardTitle"), robots: { index: false } };
}

export default async function OrgRiskDashboardPage({ params, searchParams }: PageProps<"/[locale]/app/vulnerabilities/dashboard">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Vuln");
  const session = await getSession(locale);
  const { orgs, partial } = await loadInventoryOrgs(session?.user.memberships ?? [], locale);
  const orgParam = Array.isArray(sp.org) ? sp.org[0] : sp.org;
  const org = orgs.find((o) => o.id === orgParam) ?? orgs[0];
  const res = org ? await load<VulnDashboard>(`/organizations/${org.id}/vulnerability-dashboard`, locale) : null;
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <PageHeader title={t("dashboardTitle")} subtitle={t("dashboardSubtitle")} />
      <VulnNav isPlatformAdmin={!!session?.user.is_platform_admin} />
      {!org ? (
        partial ? <Alert variant="error">{t("loadError")}</Alert> : <Alert variant="info">{t("noOrg")}</Alert>
      ) : (
        <>
          {orgs.length > 1 ? (
            <form method="get" className="flex flex-wrap items-end gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="dorg">{t("organization")}</Label>
                <Select id="dorg" name="org" defaultValue={org.id}>
                  {orgs.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name}
                    </option>
                  ))}
                </Select>
              </div>
              <Button type="submit" size="sm" variant="outline">
                {t("show")}
              </Button>
            </form>
          ) : null}
          <p className="text-sm text-muted-foreground" data-testid="dashboard-org">
            {t("dashboardScope", { org: org.name })}
          </p>
          {res && res.ok ? (
            <>
              {res.data.audits === 0 ? <Alert variant="info">{t("noAuditsForOrg")}</Alert> : null}
              <DashboardView data={res.data} />
            </>
          ) : (
            <Alert variant="error">{res && res.status === 403 ? t("forbidden") : t("loadError")}</Alert>
          )}
        </>
      )}
    </div>
  );
}
