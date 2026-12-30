import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { workspaceFor } from "@/lib/roles";
import { loadWorkspace } from "@/lib/workspace-data";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { AuditsCard } from "@/components/dashboard/audits-card";
import { EventsTable } from "@/components/dashboard/events-table";
import { KpiGrid } from "@/components/dashboard/kpi-grid";
import { PageHeader } from "@/components/dashboard/page-header";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/client">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Client" });
  return { title: t("title"), robots: { index: false } };
}

export default async function ClientPortal({ params }: PageProps<"/[locale]/app/client">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Client");
  const td = await getTranslations("Dashboard");
  const tr = await getTranslations("Roles");
  const tk = await getTranslations("OrgKind");
  const ts = await getTranslations("Settings");

  const session = await getSession(locale);
  const membership = session?.user.memberships.find((m) => workspaceFor(m) === "client");
  if (!session || !membership) return <Alert variant="warning">{t("wrongRole")}</Alert>;

  const { summary, events } = await loadWorkspace(membership.organization_id, locale);
  const canSeeOrgPosture = membership.role === "client_admin" || membership.role === "org_admin";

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
      {canSeeOrgPosture ? (
        summary ? <KpiGrid summary={summary} /> : <Alert variant="error">{td("loadError")}</Alert>
      ) : null}
      <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr] [&>*]:min-w-0">
        <AuditsCard
          organizationId={membership.organization_id}
          locale={locale}
          title={t("auditsTitle")}
          emptyBody={t("auditsEmpty")}
          countLabel={(total) => t("auditsCount", { total })}
        />
        <Card>
          <CardHeader>
            <CardTitle>{t("accountSecurity")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col items-start gap-4">
            {session.user.mfa_enabled ? (
              <Alert variant="success">
                <ShieldCheck aria-hidden />
                {t("mfaEnabled")}
              </Alert>
            ) : (
              <>
                <Alert variant="warning">
                  <ShieldAlert aria-hidden />
                  {t("mfaDisabled")}
                </Alert>
                <Button asChild variant="outline" size="sm">
                  <Link href="/app/settings">{ts("enableMfa")}</Link>
                </Button>
              </>
            )}
          </CardContent>
        </Card>
      </div>
      {canSeeOrgPosture ? <EventsTable events={events} organizationId={membership.organization_id} client /> : null}
    </div>
  );
}
