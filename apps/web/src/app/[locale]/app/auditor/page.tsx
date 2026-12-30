import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { workspaceFor } from "@/lib/roles";
import { loadWorkspace } from "@/lib/workspace-data";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { AuditsCard } from "@/components/dashboard/audits-card";
import { EventsTable } from "@/components/dashboard/events-table";
import { KpiGrid } from "@/components/dashboard/kpi-grid";
import { ModulesStatus } from "@/components/dashboard/modules-status";
import { PageHeader } from "@/components/dashboard/page-header";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/auditor">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Auditor" });
  return { title: t("title"), robots: { index: false } };
}

export default async function AuditorDashboard({ params }: PageProps<"/[locale]/app/auditor">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Auditor");
  const td = await getTranslations("Dashboard");
  const tr = await getTranslations("Roles");
  const tk = await getTranslations("OrgKind");

  const session = await getSession(locale);
  const membership = session?.user.memberships.find((m) => workspaceFor(m) === "auditor");
  if (!session || !membership) return <Alert variant="warning">{t("wrongRole")}</Alert>;

  const { summary, events } = await loadWorkspace(membership.organization_id, locale);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <PageHeader
        title={t("title")}
        subtitle={td("welcome", { name: session.user.full_name })}
        badges={
          <>
            <Badge variant="info">{tk(membership.organization_kind)}</Badge>
            <Badge>{tr(membership.role)}</Badge>
          </>
        }
      />
      {summary ? <KpiGrid summary={summary} /> : <Alert variant="error">{td("loadError")}</Alert>}
      <AuditsCard
        organizationId={membership.organization_id}
        locale={locale}
        title={t("engagementsTitle")}
        emptyBody={t("engagementsEmpty")}
        countLabel={(total) => t("engagementsCount", { total })}
      />
      <EventsTable events={events} organizationId={membership.organization_id} />
      <ModulesStatus locale={locale} />
    </div>
  );
}
