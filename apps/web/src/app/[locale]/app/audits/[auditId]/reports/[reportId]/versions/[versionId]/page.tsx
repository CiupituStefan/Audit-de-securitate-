import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { isUuid, reportBase, type Report, type ReviewItem, type VerifyResult, type VersionDetail } from "@/lib/reports";
import { AuditHeader } from "@/components/audits/audit-header";
import {
  DecisionForm,
  EditTextForm,
  SignForm,
  TransitionForm,
  VersionStatusBadge,
} from "@/components/reports/report-actions";
import { DraftDownload, PdfaBadge, RenderJobsPanel, ReportPreview } from "@/components/reports/render-jobs";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

type Params = PageProps<"/[locale]/app/audits/[auditId]/reports/[reportId]/versions/[versionId]">;

export async function generateMetadata({ params }: Params): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Reports" });
  return { title: t("versionTitle"), robots: { index: false } };
}

function Check({ ok, label }: { ok: boolean | null; label: string }) {
  const variant = ok === null ? "neutral" : ok ? "success" : "danger";
  return (
    <li className="flex items-center justify-between gap-3 border-b py-1.5 text-sm">
      <span>{label}</span>
      <Badge variant={variant}>{ok === null ? "—" : ok ? "OK" : "FAIL"}</Badge>
    </li>
  );
}

export default async function VersionPage({ params, searchParams }: Params) {
  const { locale: raw, auditId, reportId, versionId } = await params;
  const sp = await searchParams;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!isUuid(reportId) || !isUuid(versionId)) notFound();
  const t = await getTranslations("Reports");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const isProvider = audit.viewer_side !== "client";
  const rbase = `${reportBase(audit.id)}/${reportId}`;
  const path = `${rbase}/versions/${versionId}`;
  const rep = await load<Report>(rbase, locale);
  const res = await load<VersionDetail>(path, locale);
  if ((!rep.ok && rep.status === 404) || (!res.ok && res.status === 404)) notFound();
  if (!rep.ok || !res.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const v = res.data;
  const can = (a: VersionDetail["allowed_actions"][number]) => v.allowed_actions.includes(a);
  const items = isProvider ? await load<ReviewItem[]>(`${path}/items`, locale) : null;
  const verify = sp.verify === "1" ? await load<VerifyResult>(`${path}/verify`, locale) : null;
  const dt = (x: string) => format.dateTime(new Date(x), { dateStyle: "medium", timeStyle: "short" });
  const final = !!v.artifact_pdf_sha256 && ["APPROVED", "SIGNATURE_PENDING", "SIGNED", "SIGNATURE_FAILED", "PUBLISHED"].includes(v.status);
  const ds = v.dataset;
  const pending = (items?.ok ? items.data : []).filter((i) => i.category === "unconfirmed");
  const others = (items?.ok ? items.data : []).filter((i) => i.category !== "unconfirmed");
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <Link href={`/app/audits/${audit.id}/reports/${reportId}`} className="text-sm text-muted-foreground hover:text-foreground">
          ← {t(`kind.${rep.data.kind}`)}
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-lg font-semibold">
            {t(`kind.${rep.data.kind}`)} · v{v.number} · {v.language.toUpperCase()}
          </h2>
          <VersionStatusBadge status={v.status} />
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("control")}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2" data-testid="version-meta">
            <div>
              <dt className="text-xs text-muted-foreground">{t("meta.versionId")}</dt>
              <dd className="font-mono text-xs break-all">{v.id}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("meta.previous")}</dt>
              <dd className="font-mono text-xs break-all">{v.previous_version_id ?? "—"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("meta.template")}</dt>
              <dd>
                {v.template_key}@{v.template_version}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("meta.riskModel")}</dt>
              <dd>{v.risk_model_version ?? t("none")}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("meta.generated")}</dt>
              <dd>
                {dt(v.generated_at)} · {v.generated_by?.full_name ?? "—"}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t("meta.approved")}</dt>
              <dd>{v.approved_at ? `${dt(v.approved_at)} · ${v.approved_by?.full_name ?? "—"}` : "—"}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-xs text-muted-foreground">{t("meta.snapshot")}</dt>
              <dd className="font-mono text-xs break-all" data-testid="snapshot-sha">
                {v.snapshot_sha256}
              </dd>
            </div>
            {v.artifact_pdf_sha256 ? (
              <div className="sm:col-span-2">
                <dt className="text-xs text-muted-foreground">{t("meta.pdf")}</dt>
                <dd className="font-mono text-xs break-all" data-testid="pdf-sha">
                  {v.artifact_pdf_sha256}
                </dd>
              </div>
            ) : null}
            {v.artifact_pdf_sha256 ? (
              <div className="sm:col-span-2">
                <dt className="text-xs text-muted-foreground">{t("meta.pdfa")}</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <PdfaBadge validation={v.artifact_validation} />
                  <span className="text-xs text-muted-foreground">
                    {v.artifact_profile ?? t("pdfa.legacyProfile")}
                    {v.artifact_validation?.validator_version ? ` · ${v.artifact_validation.validator_version}` : ""}
                  </span>
                </dd>
              </div>
            ) : null}
            {v.reason ? (
              <div className="sm:col-span-2">
                <dt className="text-xs text-muted-foreground">{t("meta.reason")}</dt>
                <dd>{v.reason}</dd>
              </div>
            ) : null}
          </dl>
          <p className="mt-3 text-xs text-muted-foreground" data-testid="dataset">
            {t("datasetLine", {
              assets: ds.assets,
              evidence: ds.evidence,
              fc: ds.findings.confirmed,
              fu: ds.findings.unconfirmed,
              vc: ds.vulnerabilities.confirmed,
              vu: ds.vulnerabilities.unconfirmed,
            })}
          </p>
          <div className="mt-3 flex flex-wrap gap-3 text-sm">
            {final ? (
              <>
                <a href={`/api/v1${path}/render?format=pdf`} className="text-primary hover:underline" data-testid="download-pdf">
                  {t("downloadPdf")}
                </a>
                <a href={`/api/v1${path}/render?format=html`} className="text-primary hover:underline">
                  {t("downloadHtml")}
                </a>
              </>
            ) : isProvider && !["SUPERSEDED", "INVALIDATED"].includes(v.status) ? (
              <>
                <DraftDownload path={path} format="pdf" label={t("downloadDraftPdf")} />
                <DraftDownload path={path} format="html" label={t("downloadDraftHtml")} />
              </>
            ) : null}
            {isProvider ? (
              <a href={`/api/v1${path}/snapshot`} className="text-primary hover:underline">
                {t("downloadSnapshot")}
              </a>
            ) : null}
            <Link href={`/app/audits/${audit.id}/reports/${reportId}/versions/${v.id}?verify=1`} className="text-primary hover:underline" data-testid="verify-link">
              {t("verify")}
            </Link>
          </div>
          {verify?.ok ? (
            <ul className="mt-3" data-testid="verify-result">
              <Check ok={verify.data.snapshot_hash_ok} label={t("check.snapshot")} />
              <Check ok={verify.data.artifacts_stored_ok} label={t("check.stored")} />
              <Check ok={verify.data.reproducible} label={t("check.reproducible")} />
              <Check ok={verify.data.signature_ok} label={t("check.signature")} />
              <li className="flex items-center justify-between gap-3 py-1.5 text-sm">
                <span>{t("check.pdfa")}</span>
                <Badge variant="neutral">{verify.data.pdfa_status ?? "—"}</Badge>
              </li>
            </ul>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("signatureTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          <Alert variant="info">{t("signatureNotice")}</Alert>
          {v.signatures.length === 0 ? (
            <p className="text-muted-foreground" data-testid="no-signature">
              {t("noSignature")}
            </p>
          ) : (
            <ul className="flex flex-col gap-2" data-testid="signatures">
              {v.signatures.map((s) => (
                <li key={s.id} className="rounded-md border p-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={s.status === "SIGNED" ? "success" : s.status === "FAILED" ? "danger" : "warning"}>{t(`sigStatus.${s.status}`)}</Badge>
                    <span>
                      {s.provider} ({s.provider_version})
                    </span>
                    <Badge variant="neutral" data-testid="sig-qualified">
                      {s.qualified ? t("qualified") : t("notQualified")}
                    </Badge>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t("legalEffect")}: {s.legal_effect} · {s.signature_algorithm ?? "—"} · {s.error_code ?? ""}
                  </p>
                  <p className="font-mono text-xs break-all">{s.artifact_sha256}</p>
                  {s.validation?.result ? (
                    <p className="mt-1 text-xs" data-testid="sig-validation" data-result={s.validation.result}>
                      {t("sigValidation", { result: s.validation.result })}
                      {s.validated_at ? ` · ${dt(s.validated_at)}` : ""}
                    </p>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
          {can("sign") && v.artifact_pdf_sha256 ? <SignForm path={path} documentSha256={v.artifact_pdf_sha256} /> : null}
        </CardContent>
      </Card>

      {isProvider && v.render_jobs.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("job.title")}</CardTitle>
            <p className="text-xs text-muted-foreground">{t("job.note")}</p>
          </CardHeader>
          <CardContent>
            <RenderJobsPanel path={path} jobs={v.render_jobs} canCancel={isProvider} />
          </CardContent>
        </Card>
      ) : null}

      {isProvider && v.allowed_actions.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("workflow")}</CardTitle>
            {v.undecided_items > 0 ? (
              <p className="text-xs text-warning" data-testid="undecided">
                {t("undecided", { count: v.undecided_items })}
              </p>
            ) : null}
            {can("approve") ? <p className="text-xs text-muted-foreground">{t("fourEyesNote")}</p> : null}
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {can("submit") ? <TransitionForm path={path} action="submit" /> : null}
            {can("complete_review") ? <TransitionForm path={path} action="complete_review" /> : null}
            {can("approve") ? <TransitionForm path={path} action="approve" /> : null}
            {can("return") ? <TransitionForm path={path} action="return" noteRequired variant="outline" /> : null}
            {can("publish") ? <TransitionForm path={path} action="publish" /> : null}
          </CardContent>
        </Card>
      ) : null}
      {isProvider && v.status === "REVIEWER_APPROVAL" && !can("approve") && audit.permissions.review ? (
        <Alert variant="warning" data-testid="four-eyes-blocked">
          {t("fourEyesBlocked")}
        </Alert>
      ) : null}

      {isProvider && can("edit") ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("textTitle")}</CardTitle>
            <p className="text-xs text-muted-foreground">{t("textNote")}</p>
          </CardHeader>
          <CardContent>
            <EditTextForm
              path={path}
              values={{
                executive_summary: v.executive_summary,
                auditor_conclusion: v.auditor_conclusion,
                recommendations: v.recommendations,
                limitations_note: v.limitations_note,
              }}
            />
          </CardContent>
        </Card>
      ) : null}

      {isProvider && items?.ok ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("reviewTitle")}</CardTitle>
            <p className="text-xs text-muted-foreground">{t("reviewNote")}</p>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {pending.length === 0 ? <p className="text-sm text-muted-foreground">{t("nothingToReview")}</p> : null}
            <ul className="flex flex-col gap-3" data-testid="review-items">
              {pending.map((i) => (
                <li key={`${i.item_type}-${i.id}`} className="rounded-md border p-3 text-sm" data-testid={`item-${i.id}`}>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="neutral">{t(`itemType.${i.item_type}`)}</Badge>
                    <span className="font-medium">{i.label}</span>
                    <Badge variant="warning">{i.status}</Badge>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {Object.entries(i.detail)
                      .filter(([, val]) => val !== null && val !== "")
                      .map(([k, val]) => `${k}: ${val}`)
                      .join(" · ")}
                  </p>
                  {i.decision ? (
                    <p className="mt-2 rounded-md bg-muted/40 p-2 text-xs" data-testid="decision">
                      {t(`decision.${i.decision.decision}`)} — {i.decision.justification} ({i.decision.by ?? "—"})
                    </p>
                  ) : null}
                  {can("decide") ? (
                    <div className="mt-2">
                      <DecisionForm path={path} item={i} />
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
            {others.length > 0 ? (
              <details>
                <summary className="cursor-pointer text-sm">{t("otherItems", { count: others.length })}</summary>
                <ul className="mt-2 flex flex-col gap-1 text-xs">
                  {others.map((i) => (
                    <li key={`${i.item_type}-${i.id}`}>
                      {t(`itemType.${i.item_type}`)} · {i.label} · {i.status} · {t(`category.${i.category}`)}
                      {i.decision ? ` · ${t(`decision.${i.decision.decision}`)}` : ""}
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {final || (isProvider && !["SUPERSEDED", "INVALIDATED"].includes(v.status)) ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("preview")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ReportPreview path={path} final={final} />
          </CardContent>
        </Card>
      ) : null}

      {isProvider && v.events.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("decisionHistory")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ol className="flex flex-col gap-1 text-xs" data-testid="events">
              {v.events.map((e) => (
                <li key={e.id}>
                  {dt(e.at)} · {e.actor?.full_name ?? "—"} · {t(`event.${e.kind}` as Parameters<typeof t>[0])}
                  {e.from_status || e.to_status ? ` · ${e.from_status ?? "∅"} → ${e.to_status ?? "∅"}` : ""}
                  {e.note ? ` · ${e.note}` : ""}
                </li>
              ))}
            </ol>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
