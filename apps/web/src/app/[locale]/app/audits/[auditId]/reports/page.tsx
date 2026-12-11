import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { reportBase, type Report, type ReportsDashboard } from "@/lib/reports";
import { AuditHeader } from "@/components/audits/audit-header";
import { CreateReportForm, VersionStatusBadge } from "@/components/reports/report-actions";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/reports">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Reports" });
  return { title: t("title"), robots: { index: false } };
}

export default async function AuditReportsPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/reports">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Reports");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const isProvider = audit.viewer_side !== "client";
  const res = await load<Report[]>(reportBase(audit.id), locale);
  const dash = await load<ReportsDashboard>("/reports/dashboard", locale);
  const signature = dash.ok ? dash.data.signature : null;
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("title")}</h2>
        <p className="text-sm text-muted-foreground">{isProvider ? t("subtitleProvider") : t("subtitleClient")}</p>
      </div>
      {isProvider ? (
        <nav className="flex flex-wrap gap-2 text-sm">
          <Link href={`/app/audits/${audit.id}/reports/compliance`} className="rounded-md border px-3 py-1.5 font-medium text-muted-foreground hover:text-foreground">
            {t("complianceTitle")}
          </Link>
        </nav>
      ) : null}
      {isProvider && signature ? (
        <Alert variant={signature.available ? "warning" : "info"} data-testid="signature-provider">
          {signature.available ? t("signatureSandbox", { provider: signature.provider ?? "" }) : t("signatureUnavailable")}
        </Alert>
      ) : null}
      {isProvider && audit.permissions.manage_reports ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("newReport")}</CardTitle>
          </CardHeader>
          <CardContent>
            <CreateReportForm auditId={audit.id} />
          </CardContent>
        </Card>
      ) : null}
      {!res.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : res.data.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="reports-empty">
          {isProvider ? t("noReports") : t("noPublished")}
        </p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="reports">
          {res.data.map((r) => (
            <li key={r.id}>
              <Card data-testid={`report-${r.kind}`}>
                <CardHeader>
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle>
                      <Link href={`/app/audits/${audit.id}/reports/${r.id}`} className="hover:underline">
                        {t(`kind.${r.kind}`)}
                      </Link>
                    </CardTitle>
                    {r.latest ? <VersionStatusBadge status={r.latest.status} /> : null}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {r.latest
                      ? t("latestLine", {
                          number: r.latest.number,
                          date: format.dateTime(new Date(r.latest.generated_at), { dateStyle: "medium", timeStyle: "short" }),
                          count: r.versions,
                        })
                      : t("noVersion")}
                  </p>
                </CardHeader>
              </Card>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
