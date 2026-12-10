import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { ArrowLeft } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { epssText, isCveId, paramText, type VulnerabilityDetail } from "@/lib/vuln";
import { PageHeader } from "@/components/dashboard/page-header";
import { CvssValue, EpssValue, KevBadge } from "@/components/vuln/badges";
import { tx } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/vulnerabilities/[cveId]">): Promise<Metadata> {
  const { cveId } = await params;
  return { title: isCveId(cveId) ? cveId : "CVE", robots: { index: false } };
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-3 gap-2 border-b py-1.5 text-sm last:border-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="col-span-2 break-all">{children}</dd>
    </div>
  );
}

function range(r: VulnerabilityDetail["cpe_ranges"][number]): string {
  const parts = [];
  if (r.version_start_including) parts.push(`≥ ${r.version_start_including}`);
  if (r.version_start_excluding) parts.push(`> ${r.version_start_excluding}`);
  if (r.version_end_including) parts.push(`≤ ${r.version_end_including}`);
  if (r.version_end_excluding) parts.push(`< ${r.version_end_excluding}`);
  if (!parts.length) parts.push(r.version === "*" ? "*" : `= ${r.version}`);
  return parts.join(", ");
}

export default async function CvePage({ params }: PageProps<"/[locale]/app/vulnerabilities/[cveId]">) {
  const { locale: raw, cveId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!isCveId(cveId)) notFound();
  const t = await getTranslations("Vuln");
  const format = await getFormatter();
  const res = await load<VulnerabilityDetail>(`/vulnerabilities/${cveId}`, locale);
  if (!res.ok && res.status === 404) notFound();
  if (!res.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const v = res.data;
  const dt = (x: string | null) => (x ? format.dateTime(new Date(x), { dateStyle: "medium", timeStyle: "short" }) : "—");
  const d = (x: string | null) => (x ? format.dateTime(new Date(x), { dateStyle: "medium" }) : "—");

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <Link href="/app/vulnerabilities" className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" />
        {t("backToIntel")}
      </Link>
      <PageHeader title={v.cve_id} subtitle={v.description ?? t("noNvdRecord")} />
      <div className="flex flex-wrap items-center gap-2" data-testid="cve-summary">
        <span className="text-sm">
          {t("cvss")}: <CvssValue score={v.cvss_base_score} version={v.cvss_version} />
        </span>
        {v.cvss_severity ? <Badge>{v.cvss_severity}</Badge> : null}
        <span className="text-sm">
          · {t("epss")}: <EpssValue score={v.epss_score} />
        </span>
        <KevBadge listed={v.kev_listed} />
        {v.nvd_status ? <Badge variant={v.nvd_status === "Rejected" ? "danger" : "neutral"}>{v.nvd_status}</Badge> : null}
      </div>
      <Alert variant="info">{t("cvssNotRisk")}</Alert>
      {!v.has_nvd_record ? <Alert variant="warning">{t("nvdMissing")}</Alert> : null}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("provenance")}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl>
              <Row label={t("nvdSource")}>{v.nvd_source_identifier ?? "—"}</Row>
              <Row label={t("published")}>{dt(v.published_at)}</Row>
              <Row label={t("lastModified")}>{dt(v.nvd_last_modified)}</Row>
              <Row label={t("nvdImported")}>{dt(v.nvd_imported_at)}</Row>
              <Row label={t("nvdChecked")}>{dt(v.nvd_checked_at)}</Row>
              <Row label={t("rawSha")}>
                <span className="font-mono text-xs">{v.nvd_raw_sha256 ?? "—"}</span>
              </Row>
              <Row label={t("cwes")}>{v.cwes.length ? v.cwes.join(", ") : "—"}</Row>
            </dl>
            <p className="mt-2 text-xs text-muted-foreground">{t("nvdAttribution")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("threatIntel")}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl>
              <Row label={t("kevListed")}>{v.kev_listed ? t("yes") : v.kev_removed_at ? t("kevRemoved", { date: d(v.kev_removed_at) }) : t("no")}</Row>
              <Row label={t("kevAdded")}>{d(v.kev_date_added)}</Row>
              <Row label={t("kevDue")}>{d(v.kev_due_date)}</Row>
              <Row label={t("kevRansomware")}>{v.kev_ransomware_use ?? "—"}</Row>
              <Row label={t("kevAction")}>{v.kev_required_action ?? "—"}</Row>
              <Row label={t("kevCatalog")}>{v.kev_catalog_version ?? "—"}</Row>
              <Row label={t("epss")}>
                {epssText(v.epss_score) ?? t("unknown")}
                {v.epss_percentile ? ` · ${t("percentile")}: ${epssText(v.epss_percentile)}` : ""}
              </Row>
              <Row label={t("epssDate")}>
                {d(v.epss_date)}
                {v.epss_model_version ? ` · ${v.epss_model_version}` : ""}
              </Row>
            </dl>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("cvssMetrics")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <p className="text-xs text-muted-foreground">{t("cvssMetricsNote")}</p>
          {v.metrics.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noMetrics")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm" data-testid="cvss-metrics">
                <thead className="text-left text-xs text-muted-foreground">
                  <tr>
                    <th className="py-1 pr-3">{t("version")}</th>
                    <th className="py-1 pr-3">{t("metricSource")}</th>
                    <th className="py-1 pr-3">{t("vector")}</th>
                    <th className="py-1 pr-3">{t("sourceScore")}</th>
                    <th className="py-1 pr-3">{t("computedScore")}</th>
                    <th className="py-1">{t("validation")}</th>
                  </tr>
                </thead>
                <tbody>
                  {v.metrics.map((m, i) => (
                    <tr key={i} className="border-t align-top">
                      <td className="py-1.5 pr-3">{m.version}</td>
                      <td className="py-1.5 pr-3">
                        {m.source}
                        {m.metric_type ? ` (${m.metric_type})` : ""}
                      </td>
                      <td className="py-1.5 pr-3 font-mono text-xs break-all">{m.vector ?? "—"}</td>
                      <td className="py-1.5 pr-3">
                        <CvssValue score={m.source_base_score} />
                      </td>
                      <td className="py-1.5 pr-3">
                        <CvssValue score={m.computed_base_score} />
                      </td>
                      <td className="py-1.5">
                        <Badge variant={m.validation === "valid" ? "success" : "warning"}>{t(`validationStatus.${m.validation}`)}</Badge>
                        {m.calculator ? <span className="ml-1 text-xs text-muted-foreground">{m.calculator}</span> : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("affectedProducts")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {v.cpe_ranges_total > v.cpe_ranges.length ? (
            <p className="text-xs text-muted-foreground">{t("rangesTruncated", { shown: v.cpe_ranges.length, total: v.cpe_ranges_total })}</p>
          ) : null}
          {v.cpe_ranges.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("noRanges")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm" data-testid="cpe-ranges">
                <thead className="text-left text-xs text-muted-foreground">
                  <tr>
                    <th className="py-1 pr-3">{t("vendor")}</th>
                    <th className="py-1 pr-3">{t("product")}</th>
                    <th className="py-1 pr-3">{t("versions")}</th>
                    <th className="py-1">{t("conditions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {v.cpe_ranges.map((r, i) => (
                    <tr key={i} className="border-t">
                      <td className="py-1.5 pr-3">{r.vendor}</td>
                      <td className="py-1.5 pr-3">{r.product}</td>
                      <td className="py-1.5 pr-3 font-mono text-xs">{range(r)}</td>
                      <td className="py-1.5">{r.has_conditions ? <Badge variant="warning">{t("hasConditions")}</Badge> : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("references")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-1 text-xs break-all">
              {v.references.slice(0, 50).map((r, i) => (
                <li key={i}>
                  {r.url && r.url.startsWith("https://") ? (
                    <a href={r.url} rel="noopener noreferrer nofollow" target="_blank" className="text-primary hover:underline">
                      {r.url}
                    </a>
                  ) : (
                    (r.url ?? "").slice(0, 200)
                  )}
                  {r.tags?.length ? <span className="text-muted-foreground"> · {r.tags.join(", ")}</span> : null}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("sourceHistory")}</CardTitle>
          </CardHeader>
          <CardContent>
            {v.history.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("noData")}</p>
            ) : (
              <ul className="flex flex-col gap-2 text-xs" data-testid="cve-history">
                {v.history.map((h, i) => (
                  <li key={i} className="rounded-md border p-2">
                    <span className="font-medium">{tx(t, `historyChange.${h.change}`, h.change)}</span>
                    <span className="text-muted-foreground">
                      {" "}
                      · {t(`feed.${h.source}`)} · {dt(h.at)}
                    </span>
                    {Object.keys(h.current).length ? (
                      <p className="mt-1 font-mono break-all text-muted-foreground">
                        {Object.entries(h.current)
                          .map(([k, x]) => `${k}=${paramText(x)}`)
                          .join(" · ")}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
