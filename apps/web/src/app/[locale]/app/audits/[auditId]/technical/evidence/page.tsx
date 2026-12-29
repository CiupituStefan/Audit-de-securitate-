import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import type { Evidence } from "@/lib/technical";
import { AuditHeader } from "@/components/audits/audit-header";
import { OutcomeBadge, ValidationBadge } from "@/components/technical/badges";
import { EvidenceActions } from "@/components/technical/evidence-actions";
import { AuditTechnicalNav } from "@/components/technical/technical-nav";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent } from "@/components/ui/card";
import { tx } from "@/lib/technical";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/evidence">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Technical" });
  return { title: t("evidenceTitle"), robots: { index: false } };
}

function bytes(n: number) {
  return n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`;
}

export default async function EvidencePage({ params }: PageProps<"/[locale]/app/audits/[auditId]/technical/evidence">) {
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
  // An ended audit does not change (Sprint 16); the API refuses it as well.
  const ended = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const res = isProvider ? await load<Evidence[]>(`/audits/${audit.id}/technical/evidence`, locale) : null;
  const when = (v: string) => format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "medium" });
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("evidenceTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("evidenceSubtitle")}</p>
      </div>
      <AuditTechnicalNav auditId={audit.id} showEvidence={isProvider} />
      {!res ? (
        // The API refuses raw evidence to the client side as well (provider_only).
        <Alert variant="info">{t("providerOnly")}</Alert>
      ) : !res.ok ? (
        <Alert variant="error">{res.status === 403 ? t("providerOnly") : t("loadError")}</Alert>
      ) : res.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("noEvidence")}</p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="evidence-list">
          {res.data.map((e) => (
            <li key={e.id}>
              <Card data-testid={`evidence-${e.check_type}`}>
                <CardContent className="flex flex-col gap-3 pt-6 text-sm lg:flex-row lg:justify-between">
                  <div className="flex min-w-0 flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-medium">{e.check_type}</span>
                      <OutcomeBadge outcome={e.outcome} />
                      <ValidationBadge validation={e.validation} />
                      <span className="text-xs text-muted-foreground">{tx(t, `locationName.${e.source}`)}</span>
                    </div>
                    <p className="break-all">
                      <span className="text-muted-foreground">{t("target")}: </span>
                      {e.target}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t("scanner")}: {e.scanner_name} {e.scanner_version} · {t("profile")}: {e.profile_key} v{e.profile_version} · {t("collected")}: {when(e.collected_at)} ·{" "}
                      {t("size")}: {bytes(e.size_bytes)}
                    </p>
                    <p className="font-mono text-[11px] text-muted-foreground break-all">
                      {t("sha256")}: {e.sha256}
                    </p>
                    {e.error_code ? (
                      <p className="text-xs text-warning">
                        {t("errorCode")}: {e.error_code}
                      </p>
                    ) : null}
                    {e.review_note ? <p className="text-xs">{e.review_note}</p> : null}
                    <Link href={`/app/audits/${audit.id}/technical/tasks/${e.task_id}`} className="w-fit text-xs text-primary hover:underline">
                      {t("taskDetails")}
                    </Link>
                  </div>
                  <div className="shrink-0 lg:w-80">
                    <EvidenceActions auditId={audit.id} evidenceId={e.id} disposedAt={e.disposed_at ?? null} canReview={audit.permissions.review_findings && !ended} />
                  </div>
                </CardContent>
              </Card>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
