import type { Metadata } from "next";
import { getFormatter, getTranslations, setRequestLocale } from "next-intl/server";
import { Search } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { buildQuery } from "@/lib/audits";
import type { Page } from "@/lib/types";
import type { FeedStatus, VulnerabilitySummary } from "@/lib/vuln";
import { Pagination } from "@/components/audits/pagination";
import { PageHeader } from "@/components/dashboard/page-header";
import { CvssValue, EpssValue, KevBadge } from "@/components/vuln/badges";
import { FeedStatusList } from "@/components/vuln/dashboard-view";
import { ManualSyncAction } from "@/components/vuln/feed-actions";
import { VulnNav } from "@/components/vuln/vuln-nav";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";

const PAGE_SIZE = 25;
const SORTS = ["modified", "published", "cvss", "epss", "kev_added"] as const;

export async function generateMetadata({ params }: PageProps<"/[locale]/app/vulnerabilities">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Vuln" });
  return { title: t("intelTitle"), robots: { index: false } };
}

function one(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

export default async function VulnerabilityIntelPage({ params, searchParams }: PageProps<"/[locale]/app/vulnerabilities">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Vuln");
  const format = await getFormatter();
  const session = await getSession(locale);
  const minCvss = one(sp.min_cvss);
  const filters = {
    q: one(sp.q)?.slice(0, 100) || undefined,
    kev: one(sp.kev) === "true" ? "true" : undefined,
    cvss_known: ["true", "false"].includes(one(sp.cvss_known) ?? "") ? one(sp.cvss_known) : undefined,
    min_cvss: minCvss && /^\d+(\.\d)?$/.test(minCvss) && Number(minCvss) <= 10 ? minCvss : undefined,
    sort: SORTS.find((s) => s === one(sp.sort)),
  };
  const page = Math.max(1, Number.parseInt(one(sp.page) ?? "1", 10) || 1);
  const [listRes, feedsRes] = await Promise.all([
    load<Page<VulnerabilitySummary>>(`/vulnerabilities${buildQuery({ ...filters, page, page_size: PAGE_SIZE })}`, locale),
    load<FeedStatus[]>("/vulnerabilities/sync/status", locale),
  ]);
  const date = (v: string | null) => (v ? format.dateTime(new Date(v), { dateStyle: "medium" }) : "—");

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <PageHeader title={t("intelTitle")} subtitle={t("intelSubtitle")} />
      <VulnNav isPlatformAdmin={!!session?.user.is_platform_admin} />
      <Alert variant="info">{t("intelNote")}</Alert>
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">{t("feedsTitle")}</h2>
        {feedsRes.ok ? <FeedStatusList feeds={feedsRes.data} /> : <Alert variant="error">{t("loadError")}</Alert>}
        <p className="text-xs text-muted-foreground">{t("nvdAttribution")}</p>
        {session?.user.is_platform_admin ? (
          <Card>
            <CardHeader>
              <CardTitle>{t("manualSyncTitle")}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <p className="text-xs text-muted-foreground">{t("manualSyncNote")}</p>
              <ManualSyncAction />
            </CardContent>
          </Card>
        ) : null}
      </section>
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">{t("searchTitle")}</h2>
        <form method="get" className="grid gap-3 rounded-md border p-3 sm:grid-cols-5" role="search">
          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <Label htmlFor="vq">{t("searchLabel")}</Label>
            <Input id="vq" name="q" defaultValue={filters.q ?? ""} maxLength={100} placeholder="CVE-2021-44228 / log4j" />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="vkev">{t("kevFilter")}</Label>
            <Select id="vkev" name="kev" defaultValue={filters.kev ?? ""}>
              <option value="">{t("all")}</option>
              <option value="true">{t("kevOnly")}</option>
            </Select>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="vcvss">{t("cvssFilter")}</Label>
            <Select id="vcvss" name="cvss_known" defaultValue={filters.cvss_known ?? ""}>
              <option value="">{t("all")}</option>
              <option value="true">{t("cvssKnown")}</option>
              <option value="false">{t("cvssUnknown")}</option>
            </Select>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="vsort">{t("sort")}</Label>
            <Select id="vsort" name="sort" defaultValue={filters.sort ?? "modified"}>
              {SORTS.map((s) => (
                <option key={s} value={s}>
                  {t(`cveSort.${s}`)}
                </option>
              ))}
            </Select>
          </div>
          <div className="sm:col-span-5">
            <Button type="submit" size="sm">
              <Search aria-hidden />
              {t("search")}
            </Button>
          </div>
        </form>
        {!listRes.ok ? (
          <Alert variant="error">{t("loadError")}</Alert>
        ) : listRes.data.items.length === 0 ? (
          <p className="text-sm text-muted-foreground" data-testid="cve-empty">
            {t("noCves")}
          </p>
        ) : (
          <>
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-sm" data-testid="cve-table">
                <thead className="bg-muted/50 text-left text-xs text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2">{t("cve")}</th>
                    <th className="px-3 py-2">{t("cvss")}</th>
                    <th className="px-3 py-2">{t("epss")}</th>
                    <th className="px-3 py-2">{t("kev")}</th>
                    <th className="px-3 py-2">{t("published")}</th>
                    <th className="px-3 py-2">{t("description")}</th>
                  </tr>
                </thead>
                <tbody>
                  {listRes.data.items.map((v) => (
                    <tr key={v.id} className="border-t align-top">
                      <td className="px-3 py-2 font-mono whitespace-nowrap">
                        <Link href={`/app/vulnerabilities/${v.cve_id}`} className="text-primary hover:underline">
                          {v.cve_id}
                        </Link>
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <CvssValue score={v.cvss_base_score} version={v.cvss_version} />
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <EpssValue score={v.epss_score} />
                      </td>
                      <td className="px-3 py-2">
                        <KevBadge listed={v.kev_listed} />
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">{date(v.published_at)}</td>
                      <td className="px-3 py-2 text-muted-foreground">
                        {v.description ? (v.description.length > 180 ? `${v.description.slice(0, 180)}…` : v.description) : t("noNvdRecord")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination basePath="/app/vulnerabilities" params={filters} page={page} pageSize={PAGE_SIZE} total={listRes.data.total} />
          </>
        )}
      </section>
    </div>
  );
}
