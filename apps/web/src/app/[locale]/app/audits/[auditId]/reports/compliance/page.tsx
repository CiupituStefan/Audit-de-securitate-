import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { frameworkHref, type FrameworkState } from "@/lib/compliance";
import { COMPLIANCE_STATUSES, type Assessment, type ComplianceCatalog } from "@/lib/reports";
import { AuditHeader } from "@/components/audits/audit-header";
import { ConclusionBadge, ListLine } from "@/components/compliance/marks";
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
  const states = await load<FrameworkState[]>(`/audits/${audit.id}/compliance`, locale);
  const tc = await getTranslations("Compliance");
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
      <Card>
        <CardHeader>
          <CardTitle>{tc("frameworksTitle")}</CardTitle>
        </CardHeader>
        <CardContent>
          {states.ok ? (
            <ul className="flex flex-col divide-y text-sm" data-testid="frameworks">
              {[...states.data]
                .sort((a, b) => Number(b.in_scope) - Number(a.in_scope))
                .map((f) => (
                  <li key={f.key} className="flex flex-col gap-2 py-3 first:pt-0" data-testid={`framework-${f.key}`}>
                    <div className="flex flex-wrap items-center gap-2">
                      {f.current ? (
                        <Link href={frameworkHref(audit.id, f.key)} className="font-medium text-primary underline underline-offset-2 hover:no-underline">
                          {f.name}
                        </Link>
                      ) : (
                        <span className="font-medium">{f.name}</span>
                      )}
                      <Badge variant={f.in_scope ? "info" : "neutral"}>{f.in_scope ? tc("inScope") : tc("notInScope")}</Badge>
                      {f.current ? <span>{tc("progress", { assessed: f.assessed, total: f.total })}</span> : null}
                      {f.no_source > 0 ? <Badge variant="warning">{tc("noSourceCount", { count: f.no_source })}</Badge> : null}
                      {f.source_problems > 0 ? <Badge variant="danger">{tc("problemCount", { count: f.source_problems })}</Badge> : null}
                    </div>
                    {f.in_scope && f.unassessed ? <p className="text-warning">{tc(`unassessed.${f.unassessed}`)}</p> : null}
                    {f.assessed > 0 ? (
                      <span className="flex flex-wrap items-center gap-2">
                        {COMPLIANCE_STATUSES.filter((x) => x !== "NOT_ASSESSED" && f.counts[x]).map((x) => (
                          <span key={x} className="inline-flex items-center gap-1">
                            <ConclusionBadge status={x} /> {f.counts[x]}
                          </span>
                        ))}
                      </span>
                    ) : null}
                    {f.current ? <ListLine list={f.current} /> : null}
                  </li>
                ))}
            </ul>
          ) : (
            <Alert variant="error">{t("loadError")}</Alert>
          )}
        </CardContent>
      </Card>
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
                    <ConclusionBadge status={a.status} />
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
