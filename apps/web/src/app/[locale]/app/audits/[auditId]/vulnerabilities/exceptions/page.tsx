import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load, loadAudit } from "@/lib/audit-data";
import type { VulnException } from "@/lib/vuln";
import { AuditHeader } from "@/components/audits/audit-header";
import { ExceptionStatusBadge } from "@/components/vuln/badges";
import { ExceptionDecisionAction, ExceptionRevokeAction } from "@/components/vuln/match-actions";
import { AuditVulnNav } from "@/components/vuln/vuln-nav";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities/exceptions">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("exceptionsTitle"), robots: { index: false } };
}

export default async function ExceptionsPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/vulnerabilities/exceptions">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Vuln");
  const ta = await getTranslations("Audits");
  const format = await getFormatter();
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const isProvider = audit.viewer_side !== "client";
  const session = await getSession(locale);
  const me = session?.user.id;
  const res = await load<VulnException[]>(`/audits/${audit.id}/vulnerabilities/exceptions`, locale);
  const d = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("exceptionsTitle")}</h2>
        <p className="text-sm text-muted-foreground">{t("exceptionsSubtitle")}</p>
      </div>
      <AuditVulnNav auditId={audit.id} isProvider={isProvider} />
      <Alert variant="info">{t("exceptionsNote")}</Alert>
      {!res.ok ? (
        <Alert variant="error">{res.status === 403 ? t("forbidden") : t("loadError")}</Alert>
      ) : res.data.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="exceptions-empty">
          {t("noExceptions")}
        </p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="exceptions">
          {res.data.map((x) => (
            <li key={x.id}>
              <Card data-testid={`exception-${x.id}`}>
                <CardHeader>
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle>
                      <Link href={`/app/audits/${audit.id}/vulnerabilities/${x.match_id}`} className="font-mono hover:underline">
                        {x.cve_id ?? x.match_id}
                      </Link>
                      {x.asset_name ? ` · ${x.asset_name}` : ""}
                    </CardTitle>
                    <ExceptionStatusBadge status={x.status} />
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t(`exceptionKindLabel.${x.kind}`)} · {t("validity", { from: d(x.starts_on), to: d(x.expires_on) })} · {t("nextReview")}: {d(x.next_review_on)} ·{" "}
                    {t("responsible")}: {x.responsible_name}
                  </p>
                </CardHeader>
                <CardContent className="flex flex-col gap-2 text-sm">
                  <p className="whitespace-pre-line">{x.reason}</p>
                  {x.compensating_controls ? (
                    <p className="whitespace-pre-line text-muted-foreground">
                      {t("compensatingControls")}: {x.compensating_controls}
                    </p>
                  ) : null}
                  {x.decision_note ? <p className="rounded-md bg-muted/40 p-2 text-xs whitespace-pre-line">{x.decision_note}</p> : null}
                  {x.status === "PENDING" && !isProvider ? (
                    x.requested_by_user_id === me ? (
                      <p className="text-xs text-warning">{t("ownExceptionNote")}</p>
                    ) : (
                      <ExceptionDecisionAction auditId={audit.id} exceptionId={x.id} />
                    )
                  ) : null}
                  {x.status === "ACTIVE" && (!isProvider || audit.permissions.review_findings) ? <ExceptionRevokeAction auditId={audit.id} exceptionId={x.id} /> : null}
                </CardContent>
              </Card>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
