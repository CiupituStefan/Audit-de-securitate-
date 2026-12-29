import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import type { FixesBeforeCompletion } from "@/lib/client-fix";
import type { BeforeCompletion } from "@/lib/client-risk";
import type { BeforeFramework } from "@/lib/compliance";
import type { GateResult, HistoryItem } from "@/lib/types";
import { AuditHeader } from "@/components/audits/audit-header";
import { AuditProgress } from "@/components/audits/audit-progress";
import { GatePanel } from "@/components/audits/gate-panel";
import { HistoryList } from "@/components/audits/history-list";
import { TransitionActions } from "@/components/audits/transition-actions";
import { FixesBeforeCompletionList } from "@/components/fixes/earlier-problems";
import { ComplianceBeforeCompletion } from "@/components/compliance/before-completion";
import { BeforeCompletionList } from "@/components/risks/carried-risks";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]">): Promise<Metadata> {
  const { locale, auditId } = await params;
  const result = await loadAudit(auditId, locale);
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "AuditDetail" });
  return { title: result.ok ? `${result.data.reference} · ${result.data.title}` : t("notFound"), robots: { index: false } };
}

export default async function AuditOverviewPage({ params }: PageProps<"/[locale]/app/audits/[auditId]">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("AuditDetail");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const ending = audit.status === "REVIEW" && audit.viewer_side !== "client";
  const [history, gate, before, fixes, compliance] = await Promise.all([
    load<HistoryItem[]>(`/audits/${audit.id}/history?limit=50`, locale),
    load<GateResult>(`/audits/${audit.id}/active-testing-eligibility`, locale),
    // Sprint 14: what stays open, read before the audit is completed.
    ending ? load<BeforeCompletion>(`/audits/${audit.id}/risk-register/before-completion`, locale) : Promise.resolve(null),
    ending ? load<FixesBeforeCompletion>(`/audits/${audit.id}/client-fixes/before-completion`, locale) : Promise.resolve(null),
    ending ? load<BeforeFramework[]>(`/audits/${audit.id}/compliance/before-completion`, locale) : Promise.resolve(null),
  ]);
  const date = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium" }) : "—");

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <Card>
        <CardHeader>
          <CardTitle>{t("progressTitle")}</CardTitle>
        </CardHeader>
        <CardContent>
          <AuditProgress status={audit.status} steps={audit.progress} />
        </CardContent>
      </Card>
      <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr] [&>*]:min-w-0">
        <div className="flex flex-col gap-6">
          <Card>
            <CardHeader>
              <CardTitle>{t("information")}</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
                {[
                  [t("reference"), audit.reference],
                  [t("client"), audit.client_organization.name],
                  [t("provider"), audit.provider_organization.name],
                  [t("lead"), `${audit.lead_auditor.full_name} (${audit.lead_auditor.email})`],
                  [t("period"), audit.start_date || audit.end_date ? `${date(audit.start_date)} – ${date(audit.end_date)}` : ta("notScheduled")],
                  [t("created"), date(audit.created_at)],
                  [t("statusChanged"), date(audit.status_changed_at)],
                ].map(([k, v]) => (
                  <div key={k} className="flex min-w-0 flex-col gap-0.5">
                    <dt className="text-muted-foreground">{k}</dt>
                    <dd className="break-words font-medium">{v}</dd>
                  </div>
                ))}
              </dl>
              {audit.description ? (
                <div className="mt-4 flex flex-col gap-1 text-sm">
                  <p className="text-muted-foreground">{t("description")}</p>
                  <p className="whitespace-pre-line">{audit.description}</p>
                </div>
              ) : null}
              {audit.cancellation_reason ? (
                <Alert variant="warning" className="mt-4">
                  {t("cancellationReason")}: {audit.cancellation_reason}
                </Alert>
              ) : null}
            </CardContent>
          </Card>
          {audit.permissions.manage || audit.permissions.review ? (
            <Card>
              <CardHeader>
                <CardTitle>{t("transitionsTitle")}</CardTitle>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                {audit.status === "REVIEW" && !audit.permissions.review ? (
                  <Alert variant="info">{t("reviewerRequired")}</Alert>
                ) : null}
                {fixes?.ok ? <FixesBeforeCompletionList auditId={audit.id} data={fixes.data} /> : null}
                {before?.ok ? <BeforeCompletionList auditId={audit.id} data={before.data} /> : null}
                {compliance?.ok ? <ComplianceBeforeCompletion auditId={audit.id} data={compliance.data} /> : null}
                <TransitionActions auditId={audit.id} allowed={audit.allowed_transitions} />
              </CardContent>
            </Card>
          ) : null}
          <HistoryList items={history.ok ? history.data : null} />
        </div>
        <div className="flex flex-col gap-6">
          <Card>
            <CardHeader>
              <CardTitle>{t("summaryTitle")}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2 text-sm">
              <p data-testid="summary-scope">
                {audit.scope.approved_version ? t("scopeApproved", { version: audit.scope.approved_version }) : t("scopeNone")}
              </p>
              {audit.scope.open_version ? (
                <p className="text-muted-foreground">{t("scopeOpen", { version: audit.scope.open_version })}</p>
              ) : null}
              <p data-testid="summary-authorization">
                {audit.authorization.active_until ? t("authActive", { date: date(audit.authorization.active_until) }) : t("authNone")}
              </p>
            </CardContent>
          </Card>
          <GatePanel gate={gate.ok ? gate.data : null} />
        </div>
      </div>
    </div>
  );
}
