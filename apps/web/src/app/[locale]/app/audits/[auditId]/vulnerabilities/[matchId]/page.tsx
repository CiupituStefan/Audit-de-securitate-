import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { ArrowLeft } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { EXCEPTION_ELIGIBLE, REVIEW_TRANSITIONS, paramText, type Justification, type MatchDetail, type RiskPreview } from "@/lib/vuln";
import { AuditHeader } from "@/components/audits/audit-header";
import { ContestItem, ContestedBadge } from "@/components/contestations/contest-item";
import { RemediationLifecycle } from "@/components/operations/remediation-lifecycle";
import type { RemediationLifecycleView } from "@/lib/operations";
import { ScanStatusBadge } from "@/components/audits/status-badges";
import { CvssValue, EpssValue, ExceptionStatusBadge, KevBadge, MatchClassBadge, RiskLevelBadge, VulnStatusBadge } from "@/components/vuln/badges";
import {
  AcknowledgeAction,
  AssessAction,
  CloseAction,
  CommentAction,
  DecisionAction,
  DocumentUploadAction,
  ExceptionRequestAction,
  LinkFindingAction,
  ProgressAction,
  RemediationAction,
  RetestAction,
} from "@/components/vuln/match-actions";
import { tx } from "@/lib/technical";
import { DisposedMark } from "@/components/retention/marks";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities/[matchId]">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("matchTitle"), robots: { index: false } };
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-3 gap-2 border-b py-1.5 text-sm last:border-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="col-span-2 break-all">{children}</dd>
    </div>
  );
}

export default async function MatchPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities/[matchId]">) {
  const { locale: raw, auditId, matchId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!UUID.test(matchId)) notFound();
  const t = await getTranslations("Vuln");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const base = `/audits/${audit.id}/vulnerabilities/${matchId}`;
  const res = await load<MatchDetail>(base, locale);
  if (!res.ok && res.status === 404) notFound();
  if (!res.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const m = res.data;
  const isProvider = audit.viewer_side !== "client";
  const p = m.permissions;
  // The conclusions of an ended audit are final; remediation continues (Sprint 16).
  const ended = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const preview = isProvider && p.review && ["CONFIRMED", "RISK_ASSESSED"].includes(m.status) ? await load<RiskPreview>(`${base}/risk-preview`, locale) : null;
  const dt = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }) : "—");
  const d = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium" }) : "—");
  const why = (j: Justification) => {
    const params = Object.fromEntries(Object.entries(j.params).map(([k, v]) => [k, paramText(v)]));
    const key = `why.${j.code.replace(/^risk\./, "")}`;
    const tr = t as unknown as ((k: string, p: Record<string, string>) => string) & { has: (k: string) => boolean };
    return tr.has(key) ? tr(key, params) : `${j.code} ${JSON.stringify(j.params)}`;
  };
  const sw = (m.evidence.software ?? {}) as Record<string, unknown>;
  const activeException = m.exceptions.some((x) => x.status === "PENDING" || x.status === "ACTIVE");
  const latest = m.assessments[0] ?? null;
  // Sprint 07: operational lifecycle (404 while no remediation exists).
  const lifecycle = m.remediation ? await load<RemediationLifecycleView>(`${base}/remediation/lifecycle`, locale) : null;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <Link href={`/app/audits/${audit.id}/vulnerabilities`} className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" />
        {t("backToMatches")}
      </Link>
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="font-mono text-xl font-semibold" data-testid="match-cve">
            {m.cve_id}
          </h2>
          <VulnStatusBadge status={m.status} />
          <MatchClassBadge value={m.match_class} />
          <KevBadge listed={m.kev_listed} />
          {m.needs_review ? <Badge variant="warning">{t("needsReview")}</Badge> : null}
          <ContestedBadge auditId={audit.id} id={m.contestation_id} label={m.contestation_label} />
        </div>
        <p className="text-sm text-muted-foreground">
          {m.asset_name} · {m.product} <span className="font-mono">{m.version ?? t("versionUnknown")}</span>
        </p>
        {m.can_contest ? <ContestItem auditId={audit.id} targetKind="vulnerability" targetId={m.id} /> : null}
        {m.vulnerability.description ? <p className="text-sm">{m.vulnerability.description}</p> : null}
      </div>
      {m.needs_review ? (
        <Alert variant="warning">
          {t("needsReviewNote", { reason: m.needs_review_reason ? (tx(t, `reviewReason.${m.needs_review_reason}`, m.needs_review_reason)) : "—" })}
        </Alert>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("correlationEvidence")}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl data-testid="match-evidence">
              <Row label={t("product")}>{[sw.vendor, sw.product].filter(Boolean).map(String).join(" ") || m.product}</Row>
              <Row label={t("version")}>{m.version ?? t("versionUnknown")}</Row>
              <Row label={t("versionSource")}>{t(`source.${m.version_source}`)}</Row>
              <Row label={t("cpe")}>
                <span className="font-mono text-xs">{sw.cpe ? String(sw.cpe) : "—"}</span> {sw.cpe_verified ? <Badge variant="success">{t("verified")}</Badge> : null}
              </Row>
              <Row label={t("method")}>{tx(t, `methodLabel.${m.method}`, m.method)}</Row>
              <Row label={t("confidence")}>{tx(t, `confidenceLevel.${m.confidence}`, m.confidence)}</Row>
              <Row label={t("ruleVersion")}>{m.rule_version}</Row>
              <Row label={t("matchedAt")}>{dt(m.matched_at)}</Row>
            </dl>
            <details className="mt-2 text-xs">
              <summary className="cursor-pointer text-muted-foreground">{t("rawEvidence")}</summary>
              {/* Reachable with the Tab key, so that it can be scrolled without a mouse. */}
              <pre tabIndex={0} role="region" aria-label={t("rawEvidence")} className="mt-1 max-h-64 overflow-auto rounded bg-muted/40 p-2 whitespace-pre-wrap break-all">{JSON.stringify(m.evidence, null, 2)}</pre>
            </details>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("sourceData")}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl>
              <Row label={t("cvss")}>
                <CvssValue score={m.vulnerability.cvss_base_score} version={m.vulnerability.cvss_version} />
                {m.vulnerability.cvss_vector ? <span className="ml-2 font-mono text-xs">{m.vulnerability.cvss_vector}</span> : null}
              </Row>
              <Row label={t("validation")}>{t(`validationStatus.${m.vulnerability.cvss_validation}`)}</Row>
              <Row label={t("epss")}>
                <EpssValue score={m.vulnerability.epss_score} /> {m.vulnerability.epss_date ? `(${d(m.vulnerability.epss_date)})` : ""}
              </Row>
              <Row label={t("kevListed")}>{m.vulnerability.kev_listed ? `${t("yes")} · ${t("kevDue")}: ${d(m.vulnerability.kev_due_date)}` : t("no")}</Row>
              <Row label={t("nvdStatusLabel")}>{m.vulnerability.nvd_status ?? "—"}</Row>
            </dl>
            <p className="mt-2 text-xs text-muted-foreground">{t("cvssNotRisk")}</p>
            <Link href={`/app/vulnerabilities/${m.cve_id}`} className="mt-1 inline-block text-xs text-primary hover:underline">
              {t("openCve")}
            </Link>
          </CardContent>
        </Card>
      </div>

      {isProvider && p.review && !ended ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("reviewTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {m.decision_note ? (
              <p className="rounded-md bg-muted/40 p-2 text-xs whitespace-pre-line">
                {t("lastDecision", { when: dt(m.decided_at) })}: {m.decision_note}
              </p>
            ) : null}
            <DecisionAction auditId={audit.id} matchId={m.id} targets={REVIEW_TRANSITIONS[m.status] ?? []} />
            {m.needs_review ? <AcknowledgeAction auditId={audit.id} matchId={m.id} /> : null}
            <LinkFindingAction auditId={audit.id} matchId={m.id} suggestions={m.suggested_findings} />
          </CardContent>
        </Card>
      ) : null}

      {m.findings.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("linkedFindings")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-1 text-sm" data-testid="linked-findings">
              {m.findings.map((f) => (
                <li key={f.id}>
                  {f.title} · {f.status} · {f.severity}
                  {f.method ? <span className="text-xs text-muted-foreground"> · {tx(t, `methodLabel.${f.method}`, f.method)}</span> : null}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("riskTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <p className="text-xs text-muted-foreground">{t("riskNote")}</p>
          {latest ? (
            <div className="flex flex-col gap-2 rounded-md border p-3" data-testid="latest-assessment">
              <div className="flex flex-wrap items-center gap-2">
                <RiskLevelBadge level={latest.level} />
                <span className="font-mono">{latest.score ?? t("noScore")}</span>
                <span className="text-xs text-muted-foreground">
                  {t("confidence")}: {tx(t, `confidenceLevel.${latest.confidence}`, latest.confidence)} · {latest.engine_version} ·{" "}
                  {dt(latest.created_at)}
                </span>
              </div>
              <ul className="list-disc pl-5 text-sm">
                {latest.justification.map((j, i) => (
                  <li key={i}>{why(j)}</li>
                ))}
              </ul>
              {latest.missing.length ? (
                <p className="text-xs text-warning">
                  {t("missingInputs")}: {latest.missing.map((x) => (tx(t, `input.${x}`, x))).join(", ")}
                </p>
              ) : null}
              {latest.auditor_note ? <p className="text-xs whitespace-pre-line">{latest.auditor_note}</p> : null}
              <p className="font-mono text-[11px] text-muted-foreground break-all">inputs_sha256 {latest.inputs_sha256}</p>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{t("noAssessment")}</p>
          )}
          {m.assessments.length > 1 ? <p className="text-xs text-muted-foreground">{t("previousAssessments", { count: m.assessments.length - 1 })}</p> : null}
          {preview && preview.ok ? (
            <div className="flex flex-col gap-2 rounded-md border border-dashed p-3" data-testid="risk-preview">
              <p className="text-xs font-medium text-muted-foreground">{t("previewTitle")}</p>
              <div className="flex flex-wrap items-center gap-2">
                <RiskLevelBadge level={preview.data.level} />
                <span className="font-mono">{preview.data.score ?? t("noScore")}</span>
                {preview.data.provisional_score ? (
                  <span className="text-xs text-muted-foreground">{t("provisionalScore", { score: preview.data.provisional_score })}</span>
                ) : null}
                <span className="text-xs text-muted-foreground">
                  {t("priority")}: {t(`priorityLabel.${preview.data.priority}`)}
                  {preview.data.suggested_due_date ? ` · ${t("dueDate")}: ${d(preview.data.suggested_due_date)}` : ""}
                </span>
              </div>
              <table className="w-full text-xs">
                <tbody>
                  {preview.data.factors.map((f, i) => (
                    <tr key={i} className="border-t">
                      <td className="py-1 pr-2">{String(f.name)}</td>
                      <td className="py-1 font-mono break-all">
                        {Object.entries(f)
                          .filter(([k]) => k !== "name")
                          .map(([k, v]) => `${k}=${paramText(v)}`)
                          .join(" · ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <ul className="list-disc pl-5 text-sm">
                {preview.data.justification.map((j, i) => (
                  <li key={i}>{why(j)}</li>
                ))}
              </ul>
              {!ended ? <AssessAction auditId={audit.id} matchId={m.id} /> : null}
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("remediationTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <p className="text-xs text-muted-foreground">{t("remediationNote")}</p>
          {m.remediation ? (
            <dl data-testid="remediation">
              <Row label={t("recommendation")}>
                <span className="whitespace-pre-line">{m.remediation.recommendation}</span>
              </Row>
              <Row label={t("priority")}>{t(`priorityLabel.${m.remediation.priority}`)}</Row>
              <Row label={t("dueDate")}>{d(m.remediation.due_date)}</Row>
              <Row label={t("ownerName")}>{m.remediation.owner_name ?? "—"}</Row>
              <Row label={t("remediationStatusLabel")}>{t(`remediationStatus.${m.remediation.status}`)}</Row>
              <Row label={t("declaredFixed")}>{dt(m.remediation.declared_fixed_at)}</Row>
              <Row label={t("verifiedFixed")}>{dt(m.remediation.verified_at)}</Row>
            </dl>
          ) : (
            <p className="text-sm text-muted-foreground">{t("noRemediation")}</p>
          )}
          {isProvider && p.review && m.status === "RISK_ASSESSED" ? <RemediationAction auditId={audit.id} matchId={m.id} /> : null}
          {!isProvider && p.remediate && ["REMEDIATION_REQUIRED", "REMEDIATION_IN_PROGRESS"].includes(m.status) ? <ProgressAction auditId={audit.id} matchId={m.id} /> : null}
          {m.remediation ? (
            <RemediationLifecycle
              auditId={audit.id}
              matchId={m.id}
              view={lifecycle && lifecycle.ok ? lifecycle.data : null}
              canPlan={!isProvider && !!p.remediate}
              canRequestRetest={isProvider && !!p.review}
            />
          ) : null}
          {m.retests.length > 0 ? (
            <ul className="flex flex-col gap-1 text-sm" data-testid="retests">
              {m.retests.map((r) => (
                <li key={r.id} className="rounded-md border p-2">
                  <span className="font-medium">{t(`retestResultLabel.${r.result}`)}</span>
                  <span className="text-xs text-muted-foreground">
                    {" "}
                    · {t(`retestMethodLabel.${r.method}`)} · {dt(r.performed_at)}
                  </span>
                  <p className="text-xs whitespace-pre-line">{r.note}</p>
                </li>
              ))}
            </ul>
          ) : null}
          {isProvider && p.review && m.status === "READY_FOR_RETEST" ? (
            <RetestAction auditId={audit.id} matchId={m.id} documents={m.documents} />
          ) : null}
          {isProvider && p.review && m.status === "RETESTED" && m.retests[0]?.result === "FIXED" ? <CloseAction auditId={audit.id} matchId={m.id} /> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("exceptionsTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {m.exceptions.length === 0 ? <p className="text-sm text-muted-foreground">{t("noExceptions")}</p> : null}
          {m.exceptions.map((x) => (
            <div key={x.id} className="flex flex-wrap items-center gap-2 text-sm">
              <ExceptionStatusBadge status={x.status} />
              {t(`exceptionKindLabel.${x.kind}`)} · {t("validity", { from: d(x.starts_on), to: d(x.expires_on) })}
            </div>
          ))}
          {m.exceptions.length > 0 ? (
            <Link href={`/app/audits/${audit.id}/vulnerabilities/exceptions`} className="text-xs text-primary hover:underline">
              {t("manageExceptions")}
            </Link>
          ) : null}
          {EXCEPTION_ELIGIBLE.includes(m.status) && !activeException && (p.review || p.remediate) ? <ExceptionRequestAction auditId={audit.id} matchId={m.id} /> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("documentsTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {m.documents.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noDocuments")}</p>
          ) : (
            <ul className="flex flex-col gap-1 text-sm" data-testid="documents">
              {m.documents.map((doc) => (
                <li key={doc.id} className="flex flex-wrap items-center gap-2">
                  {doc.disposed_at ? (
                    <>
                      {doc.filename} <DisposedMark at={doc.disposed_at} />
                    </>
                  ) : doc.scan_status === "clean" ? (
                    <a href={`/api/v1${base}/documents/${doc.id}/download`} className="text-primary underline">
                      {doc.filename}
                    </a>
                  ) : (
                    <span>{doc.filename}</span>
                  )}
                  <ScanStatusBadge status={doc.scan_status} />
                  <span className="text-xs text-muted-foreground">
                    {tx(t, `side.${doc.uploaded_side}`, doc.uploaded_side)} · {dt(doc.uploaded_at)} · sha256 {doc.sha256.slice(0, 12)}…
                  </span>
                </li>
              ))}
            </ul>
          )}
          {p.review || p.remediate ? <DocumentUploadAction auditId={audit.id} matchId={m.id} /> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("timelineTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <ol className="flex flex-col gap-2 text-sm" data-testid="timeline">
            {m.events.map((e) => (
              <li key={e.id} className="rounded-md border p-2">
                <span className="font-medium">{tx(t, `event.${e.kind}`, e.kind)}</span>
                {e.from_status || e.to_status ? (
                  <span className="text-xs">
                    {" "}
                    · {e.from_status ? (tx(t, `status.${e.from_status}`, e.from_status)) : "—"} →{" "}
                    {e.to_status ? (tx(t, `status.${e.to_status}`, e.to_status)) : "—"}
                  </span>
                ) : null}
                <span className="text-xs text-muted-foreground">
                  {" "}
                  · {e.actor_side ? (tx(t, `side.${e.actor_side}`, e.actor_side)) : "—"} · {dt(e.at)}
                </span>
                {e.note ? <p className="text-xs whitespace-pre-line">{e.note}</p> : null}
              </li>
            ))}
          </ol>
          {p.review || p.remediate ? <CommentAction auditId={audit.id} matchId={m.id} /> : null}
        </CardContent>
      </Card>
    </div>
  );
}
