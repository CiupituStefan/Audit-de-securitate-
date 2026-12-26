import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import { ruleKey, type Finding, tx } from "@/lib/technical";
import { AuditHeader } from "@/components/audits/audit-header";
import { ContestItem, ContestedBadge } from "@/components/contestations/contest-item";
import { FindingStatusBadge, SeverityBadge } from "@/components/technical/badges";
import { FindingReview } from "@/components/technical/finding-review";
import { AuditTechnicalNav } from "@/components/technical/technical-nav";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/findings">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("findingsTitle"), robots: { index: false } };
}

const SAFE_REF = /^(https:\/\/|CWE-\d+$|WASC-\d+$)/;

export default async function FindingsPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/findings">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Technical");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const isProvider = audit.viewer_side !== "client";
  const res = await load<Finding[]>(`/audits/${audit.id}/technical/findings`, locale);
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short" });
  const title = (f: Finding) => (tx(t, `rules.${ruleKey(f.rule_id)}.title`, f.title));
  const reco = (f: Finding) => (tx(t, `rules.${ruleKey(f.rule_id)}.recommendation`, f.recommendation));
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("findingsTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("findingsSubtitle")}</p>
      </div>
      <AuditTechnicalNav auditId={audit.id} showEvidence={isProvider} />
      {!isProvider ? <Alert variant="info">{t("clientFindingsNote")}</Alert> : null}
      {!res.ok ? (
        <Alert variant="error">{res.status === 403 ? t("forbidden") : t("loadError")}</Alert>
      ) : res.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("noFindings")}</p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="findings">
          {res.data.map((f) => (
            <li key={f.id} id={`finding-${f.id}`}>
              <Card data-testid={`finding-${ruleKey(f.rule_id)}`}>
                <CardHeader>
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle>{title(f)}</CardTitle>
                    <SeverityBadge severity={f.severity} />
                    <FindingStatusBadge status={f.status} />
                    <ContestedBadge auditId={audit.id} id={f.contestation_id} label={f.contestation_label} />
                    {f.cve ? <Badge variant="danger">{f.cve}</Badge> : null}
                  </div>
                  <p className="text-xs text-muted-foreground break-all">
                    {f.asset_name ? `${f.asset_name} · ` : ""}
                    {f.target} · {tx(t, `locationName.${f.source}`)} · {f.scanner} · {t("confidenceLabel")}: {tx(t, `confidence.${f.confidence}`)}
                  </p>
                </CardHeader>
                <CardContent className="flex flex-col gap-2 text-sm">
                  {f.external_title ? (
                    <p>
                      <span className="text-muted-foreground">{t("externalTitle")}: </span>
                      {f.external_title}
                    </p>
                  ) : null}
                  {Object.keys(f.params).length > 0 ? (
                    <p className="font-mono text-xs text-muted-foreground break-all">
                      {Object.entries(f.params)
                        .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
                        .join(" · ")}
                    </p>
                  ) : null}
                  <p>
                    <span className="text-muted-foreground">{t("recommendation")}: </span>
                    {reco(f)}
                  </p>
                  {f.references.length > 0 ? (
                    <p className="text-xs break-all">
                      <span className="text-muted-foreground">{t("references")}: </span>
                      {f.references.map((r, i) => (
                        <span key={r}>
                          {i > 0 ? ", " : ""}
                          {r.startsWith("https://") ? (
                            <a href={r} rel="noopener noreferrer nofollow" target="_blank" className="text-primary hover:underline">
                              {r}
                            </a>
                          ) : SAFE_REF.test(r) ? (
                            r
                          ) : (
                            r.slice(0, 200)
                          )}
                        </span>
                      ))}
                    </p>
                  ) : null}
                  <p className="text-xs text-muted-foreground">
                    {t("occurrences", { count: f.occurrences })} · {t("firstSeen")}: {when(f.first_seen_at)} · {t("lastSeen2")}: {when(f.last_seen_at)}
                    {f.reviewed_by ? ` · ${t("reviewedBy", { name: f.reviewed_by.full_name })}` : ""}
                  </p>
                  {f.review_note ? <p className="whitespace-pre-line rounded-md bg-muted/40 p-2 text-xs">{f.review_note}</p> : null}
                  {isProvider && audit.permissions.review_findings ? (
                    <FindingReview auditId={audit.id} findingId={f.id} transitions={f.allowed_transitions} />
                  ) : null}
                  {f.can_contest ? <ContestItem auditId={audit.id} targetKind="finding" targetId={f.id} /> : null}
                </CardContent>
              </Card>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
