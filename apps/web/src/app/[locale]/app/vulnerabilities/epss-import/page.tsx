import type { Metadata } from "next";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import type { FeedRun } from "@/lib/vuln";
import { tx } from "@/lib/technical";
import { PageHeader } from "@/components/dashboard/page-header";
import { EpssImportAction } from "@/components/vuln/feed-actions";
import { VulnNav } from "@/components/vuln/vuln-nav";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

type Page<T> = { items: T[]; total: number };

export async function generateMetadata({ params }: PageProps<"/[locale]/app/vulnerabilities/epss-import">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("epssImportTitle"), robots: { index: false } };
}

const STATUS_VARIANT = { succeeded: "success", partial: "warning", failed: "danger", running: "info", skipped: "neutral" } as const;

/** Offline EPSS import (Sprint 05.1) — platform administrators only; the API enforces it. */
export default async function EpssImportPage({ params }: PageProps<"/[locale]/app/vulnerabilities/epss-import">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Vuln");
  const format = await getFormatter();
  const session = await getSession(locale);
  const admin = !!session?.user.is_platform_admin;
  const runs = admin ? await load<Page<FeedRun>>("/admin/vulnerability-feeds/runs?source=first_epss&page_size=50", locale) : null;
  const dt = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short" }) : "—");
  const str = (v: unknown) => (v === undefined || v === null || v === "" ? "—" : String(v));
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <PageHeader title={t("epssImportTitle")} subtitle={t("epssImportSubtitle")} />
      <VulnNav isPlatformAdmin={admin} />
      {!admin ? (
        <Alert variant="warning">{t("platformAdminOnly")}</Alert>
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle>{t("epssImportUpload")}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <ul className="list-disc pl-5 text-xs text-muted-foreground">
                <li>{t("epssRuleFormat")}</li>
                <li>{t("epssRuleHistory")}</li>
                <li>{t("epssRuleFailure")}</li>
              </ul>
              <EpssImportAction />
            </CardContent>
          </Card>
          <section className="flex flex-col gap-3">
            <h2 className="text-lg font-semibold">{t("epssHistoryTitle")}</h2>
            {!runs || !runs.ok ? (
              <Alert variant="error">{t("loadError")}</Alert>
            ) : runs.data.items.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("epssNoRuns")}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm" data-testid="epss-runs">
                  <thead className="text-xs text-muted-foreground">
                    <tr className="border-b">
                      <th className="py-2 pr-3 font-medium">{t("epssColDate")}</th>
                      <th className="py-2 pr-3 font-medium">{t("epssColMode")}</th>
                      <th className="py-2 pr-3 font-medium">{t("epssColFile")}</th>
                      <th className="py-2 pr-3 font-medium">{t("epssColValidation")}</th>
                      <th className="py-2 pr-3 font-medium">{t("epssColScoreDate")}</th>
                      <th className="py-2 pr-3 font-medium">{t("epssColCounts")}</th>
                      <th className="py-2 font-medium">{t("epssColUser")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.data.items.map((r) => (
                      <tr key={r.id} className="border-b align-top" data-testid={`epss-run-${r.status}`}>
                        <td className="py-2 pr-3 text-xs">{dt(r.started_at)}</td>
                        <td className="py-2 pr-3 text-xs">{r.mode === "file_import" ? t("epssModeFile") : t("epssModeApi")}</td>
                        <td className="py-2 pr-3 text-xs">
                          {r.mode === "file_import" ? (
                            <>
                              <span className="block break-all">{str(r.params.file)}</span>
                              <span className="block font-mono text-muted-foreground" title={str(r.params.sha256)}>
                                {str(r.params.sha256).slice(0, 16)}…
                              </span>
                            </>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="py-2 pr-3">
                          <Badge variant={STATUS_VARIANT[r.status] ?? "neutral"}>{tx(t, `syncStatus.${r.status}`, r.status)}</Badge>
                          {r.error_code ? (
                            <span className="mt-1 block text-xs text-destructive">{tx(t, `epssError.${r.error_code}`, r.error_code)}</span>
                          ) : null}
                        </td>
                        <td className="py-2 pr-3 text-xs">
                          {str(r.params.score_date ?? r.dataset_version)}
                          {r.params.model_version ? <span className="block text-muted-foreground">{str(r.params.model_version)}</span> : null}
                        </td>
                        <td className="py-2 pr-3 text-xs">
                          {t("epssCounts", { fetched: r.fetched, updated: r.updated, unchanged: r.unchanged })}
                          {r.mode === "file_import" && r.status === "succeeded" ? (
                            <span className="block text-muted-foreground">
                              {t("epssCountsExtra", {
                                unknown: Number(r.cursor.unknown_cves ?? 0),
                                conflicts: Number(r.cursor.history_conflicts ?? 0),
                                older: Number(r.cursor.older_than_current ?? 0),
                              })}
                            </span>
                          ) : null}
                        </td>
                        <td className="py-2 font-mono text-xs">{r.triggered_by_user_id ? r.triggered_by_user_id.slice(0, 8) : t("epssSystem")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
