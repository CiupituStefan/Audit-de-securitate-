import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import type { Assessment, ComplianceCatalog } from "@/lib/reports";
import { AuditHeader } from "@/components/audits/audit-header";
import { AssessmentForm } from "@/components/reports/report-actions";
import { LinkedAnswers } from "@/components/questionnaires/linked-answers";
import type { ControlCount } from "@/lib/questionnaire";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/reports/compliance">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Reports" });
  return { title: t("complianceTitle"), robots: { index: false } };
}

export default async function CompliancePage({ params }: PageProps<"/[locale]/app/audits/[auditId]/reports/compliance">) {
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
  // The client sees compliance results only through published reports.
  if (audit.viewer_side === "client") notFound();
  const catalog = await load<ComplianceCatalog>("/compliance/catalog", locale);
  const history = await load<Assessment[]>(`/audits/${audit.id}/compliance/assessments`, locale);
  const counts = await load<ControlCount[]>(`/audits/${audit.id}/questionnaires/control-counts`, locale);
  const tq = await getTranslations("Questionnaires");
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <Link href={`/app/audits/${audit.id}/reports`} className="text-sm text-muted-foreground hover:text-foreground">
          ← {t("title")}
        </Link>
        <h2 className="text-lg font-semibold">{t("complianceTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("complianceSubtitle")}</p>
      </div>
      {catalog.ok ? <Alert variant="warning">{catalog.data.notice[locale]}</Alert> : null}
      {catalog.ok ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("catalogTitle", { version: catalog.data.version })}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-2 text-sm" data-testid="catalog">
              {catalog.data.frameworks.map((f) => (
                <li key={f.key} className="flex flex-col gap-0.5 border-b pb-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">
                      {f.name} ({f.version})
                    </span>
                    <Badge variant={f.completeness === "COMPLETE" ? "success" : "warning"} data-framework={f.key}>
                      {t(`completeness.${f.completeness}`)}
                    </Badge>
                    {f.requires_human_interpretation ? <Badge variant="info">{t("humanInterpretation")}</Badge> : null}
                    <span className="text-xs text-muted-foreground">{t("controlsCount", { count: f.controls.length })}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">{f.completeness_note[locale]}</p>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
      {catalog.ok && audit.permissions.assess_compliance ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("assessTitle")}</CardTitle>
            <p className="text-xs text-muted-foreground">{t("assessNote")}</p>
          </CardHeader>
          <CardContent>
            <AssessmentForm auditId={audit.id} frameworks={catalog.data.frameworks} locale={locale} />
          </CardContent>
        </Card>
      ) : null}
      {counts.ok ? (
        <Card data-testid="linked-answers-card">
          <CardHeader>
            <CardTitle>{tq("linkedTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <LinkedAnswers auditId={audit.id} counts={counts.data} />
          </CardContent>
        </Card>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("assessHistory")}</CardTitle>
        </CardHeader>
        <CardContent>
          {!history.ok ? (
            <Alert variant="error">{t("loadError")}</Alert>
          ) : history.data.length === 0 ? (
            <p className="text-sm text-muted-foreground" data-testid="assessments-empty">
              {t("noAssessments")}
            </p>
          ) : (
            <ul className="flex flex-col gap-2 text-sm" data-testid="assessments">
              {history.data.map((a) => (
                <li key={a.id} className="rounded-md border p-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs">
                      {a.framework} · {a.control_id}
                    </span>
                    <Badge variant="neutral">{t(`compliance.${a.status}`)}</Badge>
                    <span className="text-xs text-muted-foreground">
                      {a.assessed_by?.full_name ?? "—"} · {format.dateTime(new Date(a.assessed_at), { dateStyle: "medium", timeStyle: "short" })}
                    </span>
                  </div>
                  <p className="mt-1 whitespace-pre-line">{a.justification}</p>
                  {a.recommendation ? <p className="text-xs text-muted-foreground">{a.recommendation}</p> : null}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
