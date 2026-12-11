import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { isUuid, reportBase, type Report, type VersionSummary } from "@/lib/reports";
import { AuditHeader } from "@/components/audits/audit-header";
import { GenerateVersionForm, VersionStatusBadge } from "@/components/reports/report-actions";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/reports/[reportId]">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Reports" });
  return { title: t("versionsTitle"), robots: { index: false } };
}

export default async function ReportPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/reports/[reportId]">) {
  const { locale: raw, auditId, reportId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!isUuid(reportId)) notFound();
  const t = await getTranslations("Reports");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const base = `${reportBase(audit.id)}/${reportId}`;
  const rep = await load<Report>(base, locale);
  if (!rep.ok && rep.status === 404) notFound();
  if (!rep.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const versions = await load<VersionSummary[]>(`${base}/versions`, locale);
  const list = versions.ok ? versions.data : [];
  const isProvider = audit.viewer_side !== "client";
  const latest = list[0];
  const canGenerate = isProvider && audit.permissions.manage_reports && latest?.status !== "SIGNATURE_PENDING";
  const needsReason = !!latest && (latest.status === "SIGNED" || latest.status === "PUBLISHED" || list.some((v) => v.status === "PUBLISHED"));
  const dt = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" });
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <Link href={`/app/audits/${audit.id}/reports`} className="text-sm text-muted-foreground hover:text-foreground">
          ← {t("title")}
        </Link>
        <h2 className="text-lg font-semibold">{t(`kind.${rep.data.kind}`)}</h2>
        <p className="text-sm text-muted-foreground">{t("versionsSubtitle")}</p>
      </div>
      {canGenerate ? (
        <Card>
          <CardHeader>
            <CardTitle>{list.length ? t("newVersion") : t("firstVersion")}</CardTitle>
            <p className="text-xs text-muted-foreground">{t("generateNote")}</p>
          </CardHeader>
          <CardContent>
            <GenerateVersionForm
              auditId={audit.id}
              reportId={reportId}
              sections={rep.data.available_sections}
              mandatory={rep.data.mandatory_sections}
              needsReason={needsReason}
            />
          </CardContent>
        </Card>
      ) : null}
      {list.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="versions-empty">
          {t("noVersion")}
        </p>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>{t("history")}</CardTitle>
          </CardHeader>
          <CardContent>
            <table className="w-full text-sm" data-testid="versions">
              <thead className="text-left text-xs text-muted-foreground">
                <tr>
                  <th className="py-1 pr-3">{t("col.version")}</th>
                  <th className="py-1 pr-3">{t("col.status")}</th>
                  <th className="py-1 pr-3">{t("col.generated")}</th>
                  <th className="py-1 pr-3">{t("col.author")}</th>
                  <th className="py-1 pr-3">{t("col.approver")}</th>
                  <th className="py-1">{t("col.dataset")}</th>
                </tr>
              </thead>
              <tbody>
                {list.map((v) => (
                  <tr key={v.id} className="border-t align-top" data-testid={`version-${v.number}`}>
                    <td className="py-2 pr-3">
                      <Link href={`/app/audits/${audit.id}/reports/${reportId}/versions/${v.id}`} className="font-medium text-primary hover:underline">
                        v{v.number} · {v.language.toUpperCase()}
                      </Link>
                      {v.reason ? <p className="text-xs text-muted-foreground">{v.reason}</p> : null}
                    </td>
                    <td className="py-2 pr-3">
                      <VersionStatusBadge status={v.status} />
                    </td>
                    <td className="py-2 pr-3">{dt(v.generated_at)}</td>
                    <td className="py-2 pr-3">{v.generated_by?.full_name ?? "—"}</td>
                    <td className="py-2 pr-3">{v.approved_by?.full_name ?? "—"}</td>
                    <td className="py-2 font-mono text-xs break-all">{v.snapshot_sha256.slice(0, 16)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
